#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Author: Joao Paulo Figueiredo Guedes - th3g3ntl3m4n84 - https://github.com/th3g3ntl3m4n84
# sid2sam.py - Resolve Windows/AD SIDs to sAMAccountName using Impacket.
#
# Methods:
#   lsarpc : MS-LSAT LsarLookupSids over \pipe\lsarpc (SMB). Works against DCs
#            and member servers; resolves local, domain, BUILTIN and
#            well-known SIDs (and trusted-domain SIDs via the DC).
#   ldap   : Searches (objectSid=<binary SID>) on a DC. Also returns DN and
#            objectClass. Supports LDAPS.
#
# Auth follows the usual Impacket conventions: password, -hashes, -k / -aesKey.
#
# Examples:
#   sid2sam.py corp.local/jdoe:'Passw0rd!'@dc01.corp.local S-1-5-21-111-222-333-1104
#   sid2sam.py corp.local/jdoe@10.0.0.10 -hashes :31d6cfe0d16ae931b73c59d7e0c089c0 -file sids.txt
#   sid2sam.py corp.local/jdoe:pass@dc01 -rids 500,512,1104-1120      # domain SID auto-detected
#   sid2sam.py corp.local/jdoe@dc01.corp.local -k -no-pass -method ldap S-1-5-21-...-1104
#   sid2sam.py corp.local/jdoe:pass@dc01 -method ldap -ldaps -json -o out.json S-1-5-21-...-512
#
# For authorized security testing only.

import argparse
import json
import logging
import re
import sys
from getpass import getpass

from impacket import version
from impacket.examples import logger
from impacket.examples.utils import parse_target
from impacket.dcerpc.v5 import transport, lsat, lsad
from impacket.dcerpc.v5.dtypes import MAXIMUM_ALLOWED
from impacket.dcerpc.v5.lsat import SID_NAME_USE
from impacket.dcerpc.v5.rpcrt import DCERPCException
from impacket.ldap import ldap as ldap_impacket, ldapasn1
from impacket.ldap.ldaptypes import LDAP_SID

SID_RE = re.compile(r'^S-1-\d+(-\d+)+$', re.IGNORECASE)
LSA_BATCH = 1000  # SIDs per LsarLookupSids call


# --------------------------------------------------------------------------- helpers

def sid_to_ldap_filter(sid: str) -> str:
    """Convert canonical SID string to an escaped binary LDAP filter value."""
    s = LDAP_SID()
    s.fromCanonical(sid)
    return ''.join('\\%02x' % b for b in s.getData())


def domain_to_basedn(domain: str) -> str:
    return ','.join('DC=%s' % p for p in domain.split('.') if p)


def expand_rids(spec: str):
    """'500,512,1100-1105' -> [500, 512, 1100, ..., 1105]"""
    out = []
    for part in spec.split(','):
        part = part.strip()
        if not part:
            continue
        if '-' in part:
            a, b = part.split('-', 1)
            out.extend(range(int(a), int(b) + 1))
        else:
            out.append(int(part))
    return out


def blank_result(sid):
    return {'sid': sid, 'domain': None, 'samaccountname': None,
            'type': None, 'dn': None, 'resolved': False}


# --------------------------------------------------------------------------- LSARPC

class LsaResolver:
    def __init__(self, username, password, domain, lmhash, nthash, aesKey,
                 do_kerberos, kdcHost, target, target_ip, port):
        self.username, self.password, self.domain = username, password, domain
        self.lmhash, self.nthash, self.aesKey = lmhash, nthash, aesKey
        self.do_kerberos, self.kdcHost = do_kerberos, kdcHost
        self.target, self.target_ip, self.port = target, target_ip, port
        self.dce = None
        self.policy = None

    def connect(self):
        binding = r'ncacn_np:%s[\pipe\lsarpc]' % self.target
        rpct = transport.DCERPCTransportFactory(binding)
        rpct.set_dport(self.port)
        rpct.setRemoteHost(self.target_ip)
        rpct.set_credentials(self.username, self.password, self.domain,
                             self.lmhash, self.nthash, self.aesKey)
        rpct.set_kerberos(self.do_kerberos, self.kdcHost)
        self.dce = rpct.get_dce_rpc()
        self.dce.connect()
        self.dce.bind(lsat.MSRPC_UUID_LSAT)
        resp = lsad.hLsarOpenPolicy2(self.dce, MAXIMUM_ALLOWED | lsat.POLICY_LOOKUP_NAMES)
        self.policy = resp['PolicyHandle']
        logging.debug('LSARPC bound and policy opened on %s', self.target)

    def domain_sid(self):
        resp = lsad.hLsarQueryInformationPolicy2(
            self.dce, self.policy,
            lsad.POLICY_INFORMATION_CLASS.PolicyAccountDomainInformation)
        info = resp['PolicyInformation']['PolicyAccountDomainInfo']
        return info['DomainName'], info['DomainSid'].formatCanonical()

    def resolve(self, sids):
        results = {}
        for i in range(0, len(sids), LSA_BATCH):
            batch = sids[i:i + LSA_BATCH]
            try:
                resp = lsat.hLsarLookupSids(self.dce, self.policy, batch,
                                            lsat.LSAP_LOOKUP_LEVEL.LsapLookupWksta)
            except DCERPCException as e:
                msg = str(e)
                if 'STATUS_NONE_MAPPED' in msg:
                    for s in batch:
                        results[s] = blank_result(s)
                    continue
                elif 'STATUS_SOME_NOT_MAPPED' in msg:
                    resp = e.get_packet()
                else:
                    raise

            domains = resp['ReferencedDomains']['Domains']
            for n, item in enumerate(resp['TranslatedNames']['Names']):
                sid = batch[n]
                r = blank_result(sid)
                use = item['Use']
                if use != SID_NAME_USE.SidTypeUnknown and use != SID_NAME_USE.SidTypeInvalid:
                    idx = item['DomainIndex']
                    r['domain'] = domains[idx]['Name'] if idx >= 0 else ''
                    r['samaccountname'] = item['Name']
                    r['type'] = SID_NAME_USE.enumItems(use).name.replace('SidType', '')
                    r['resolved'] = True
                results[sid] = r
        return results

    def close(self):
        if self.dce is None:
            return
        try:
            if self.policy is not None:
                lsad.hLsarClose(self.dce, self.policy)
        except Exception:
            pass
        try:
            self.dce.disconnect()
        except Exception:
            pass


# --------------------------------------------------------------------------- LDAP

class LdapResolver:
    def __init__(self, username, password, domain, lmhash, nthash, aesKey,
                 do_kerberos, kdcHost, target, target_ip, use_ldaps, base_dn):
        self.username, self.password, self.domain = username, password, domain
        self.lmhash, self.nthash, self.aesKey = lmhash, nthash, aesKey
        self.do_kerberos, self.kdcHost = do_kerberos, kdcHost
        self.target, self.target_ip = target, target_ip
        self.scheme = 'ldaps' if use_ldaps else 'ldap'
        self.base_dn = base_dn or domain_to_basedn(domain)
        self.conn = None

    def connect(self):
        url = '%s://%s' % (self.scheme, self.target)
        self.conn = ldap_impacket.LDAPConnection(url, self.base_dn, self.target_ip)
        if self.do_kerberos:
            self.conn.kerberosLogin(self.username, self.password, self.domain,
                                    self.lmhash, self.nthash, self.aesKey,
                                    kdcHost=self.kdcHost)
        else:
            self.conn.login(self.username, self.password, self.domain,
                            self.lmhash, self.nthash)
        logging.debug('LDAP bind OK on %s (base %s)', url, self.base_dn)

    def domain_sid(self):
        resp = self.conn.search(searchBase=self.base_dn,
                                scope=ldapasn1.Scope('baseObject'),
                                searchFilter='(objectClass=*)',
                                attributes=['objectSid'])
        for e in resp:
            if not isinstance(e, ldapasn1.SearchResultEntry):
                continue
            for a in e['attributes']:
                if str(a['type']).lower() == 'objectsid':
                    return self.domain, LDAP_SID(bytes(a['vals'][0])).formatCanonical()
        raise RuntimeError('Could not read domain objectSid from %s' % self.base_dn)

    def resolve(self, sids):
        results = {}
        for sid in sids:
            r = blank_result(sid)
            try:
                flt = '(objectSid=%s)' % sid_to_ldap_filter(sid)
                resp = self.conn.search(searchFilter=flt,
                                        attributes=['sAMAccountName', 'distinguishedName',
                                                    'objectClass', 'name'])
            except ldap_impacket.LDAPSearchError as e:
                resp = e.getAnswers()
            for e in resp:
                if not isinstance(e, ldapasn1.SearchResultEntry):
                    continue
                attrs = {}
                for a in e['attributes']:
                    attrs[str(a['type']).lower()] = [str(v) for v in a['vals']]
                r['dn'] = str(e['objectName'])
                classes = attrs.get('objectclass', [])
                r['type'] = classes[-1] if classes else None
                sam = attrs.get('samaccountname', [None])[0]
                if sam is None and 'foreignSecurityPrincipal' in classes:
                    sam = attrs.get('name', [sid])[0]   # FSP has no sAMAccountName
                r['samaccountname'] = sam
                dcs = [p[3:] for p in r['dn'].split(',') if p.upper().startswith('DC=')]
                r['domain'] = '.'.join(dcs).upper() if dcs else self.domain
                r['resolved'] = sam is not None
                break
            results[sid] = r
        return results

    def close(self):
        if self.conn:
            try:
                self.conn.close()
            except Exception:
                pass


# --------------------------------------------------------------------------- output

def print_table(rows):
    print()
    print('%-48s %-32s %-16s %s' % ('SID', 'DOMAIN\\sAMAccountName', 'TYPE', 'DN'))
    print('%-48s %-32s %-16s %s' % ('-' * 47, '-' * 31, '-' * 15, '-' * 20))
    for r in rows:
        if r['resolved']:
            name = '%s\\%s' % (r['domain'], r['samaccountname']) if r['domain'] else r['samaccountname']
        else:
            name = '<unresolved>'
        print('%-48s %-32s %-16s %s' % (r['sid'], name, r['type'] or '', r['dn'] or ''))
    ok = sum(1 for r in rows if r['resolved'])
    print('\n[*] %d/%d SIDs resolved' % (ok, len(rows)))


# --------------------------------------------------------------------------- main

def main():
    print(version.BANNER)
    p = argparse.ArgumentParser(add_help=True,
                                description='Resolve SIDs to sAMAccountName (LSARPC or LDAP) via Impacket.')
    p.add_argument('target', help='[[domain/]username[:password]@]<targetName or address>')
    p.add_argument('sids', nargs='*', help='One or more SIDs (S-1-5-21-...)')

    g = p.add_argument_group('input')
    g.add_argument('-file', metavar='FILE', help='File with one SID per line')
    g.add_argument('-rids', metavar='LIST',
                   help='RIDs relative to the domain SID, e.g. 500,512,1100-1150 '
                        '(domain SID is queried automatically unless -domain-sid is set)')
    g.add_argument('-domain-sid', metavar='SID', help='Domain SID to use with -rids')

    g = p.add_argument_group('method')
    g.add_argument('-method', choices=['lsarpc', 'ldap'], default='lsarpc',
                   help='Lookup method (default: lsarpc)')
    g.add_argument('-ldaps', action='store_true', help='Use LDAPS (636) for -method ldap')
    g.add_argument('-base-dn', metavar='DN', help='LDAP base DN (default: derived from domain)')
    g.add_argument('-port', choices=['139', '445'], default='445', help='SMB port for lsarpc')

    g = p.add_argument_group('authentication')
    g.add_argument('-hashes', metavar='LMHASH:NTHASH', help='NTLM hashes, format is LMHASH:NTHASH')
    g.add_argument('-no-pass', action='store_true', help="don't ask for password (useful for -k)")
    g.add_argument('-k', action='store_true',
                   help='Use Kerberos authentication (ccache from KRB5CCNAME)')
    g.add_argument('-aesKey', metavar='hex key', help='AES key for Kerberos (128 or 256 bits)')
    g.add_argument('-dc-ip', metavar='ip address', help='IP of the KDC / domain controller')
    g.add_argument('-target-ip', metavar='ip address',
                   help='IP of the target (when target is a NetBIOS/DNS name that does not resolve)')

    g = p.add_argument_group('output')
    g.add_argument('-json', action='store_true', help='Print results as JSON')
    g.add_argument('-o', metavar='FILE', help='Write results to FILE (JSON if -json, else CSV)')
    g.add_argument('-ts', action='store_true', help='Add timestamp to log lines')
    g.add_argument('-debug', action='store_true', help='Turn DEBUG output ON')

    if len(sys.argv) == 1:
        p.print_help()
        sys.exit(1)
    options = p.parse_args()

    # Impacket <= 0.12: init(ts) ; >= 0.13: init(ts, debug)
    try:
        logger.init(options.ts, options.debug)
    except TypeError:
        logger.init(options.ts)
    if options.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    domain, username, password, address = parse_target(options.target)
    if domain is None:
        domain = ''
    if options.target_ip is None:
        options.target_ip = address
    if options.aesKey:
        options.k = True
    lmhash, nthash = '', ''
    if options.hashes:
        lmhash, nthash = options.hashes.split(':')
    if password == '' and username != '' and options.hashes is None and not options.no_pass and options.aesKey is None:
        password = getpass('Password:')

    # ----- collect SIDs
    sids = list(options.sids)
    if options.file:
        with open(options.file) as fh:
            sids += [l.strip() for l in fh if l.strip() and not l.startswith('#')]

    common = dict(username=username, password=password, domain=domain,
                  lmhash=lmhash, nthash=nthash, aesKey=options.aesKey,
                  do_kerberos=options.k, kdcHost=options.dc_ip,
                  target=address, target_ip=options.target_ip)

    if options.method == 'lsarpc':
        resolver = LsaResolver(port=int(options.port), **common)
    else:
        if not domain and not options.base_dn:
            logging.error('LDAP method needs a domain in the target string or -base-dn')
            sys.exit(1)
        resolver = LdapResolver(use_ldaps=options.ldaps, base_dn=options.base_dn, **common)

    try:
        resolver.connect()

        if options.rids:
            dsid = options.domain_sid
            if not dsid:
                dname, dsid = resolver.domain_sid()
                logging.info('Domain SID for %s: %s', dname, dsid)
            sids += ['%s-%d' % (dsid, rid) for rid in expand_rids(options.rids)]

        bad = [s for s in sids if not SID_RE.match(s)]
        if bad:
            for s in bad:
                logging.warning('Skipping invalid SID: %s', s)
        sids = list(dict.fromkeys(s.upper() for s in sids if SID_RE.match(s)))
        if not sids:
            logging.error('No valid SIDs supplied (use positional SIDs, -file or -rids)')
            sys.exit(1)

        logging.info('Resolving %d SID(s) via %s on %s', len(sids), options.method.upper(), address)
        results = resolver.resolve(sids)
    except Exception as e:
        if options.debug:
            import traceback
            traceback.print_exc()
        logging.error(str(e))
        sys.exit(1)
    finally:
        resolver.close()

    rows = [results.get(s, blank_result(s)) for s in sids]

    if options.json:
        print(json.dumps(rows, indent=2))
    else:
        print_table(rows)

    if options.o:
        with open(options.o, 'w', newline='') as fh:
            if options.json:
                json.dump(rows, fh, indent=2)
            else:
                import csv
                w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
                w.writeheader()
                w.writerows(rows)
        logging.info('Results written to %s', options.o)


if __name__ == '__main__':
    main()
