# sid2sam

Resolve Windows / Active Directory SIDs to `sAMAccountName` using [Impacket](https://github.com/fortra/impacket).

## Methods

- **lsarpc** (default) — MS-LSAT `LsarLookupSids` over `\pipe\lsarpc` (SMB). Works against DCs and member servers; resolves local, domain, BUILTIN, well-known and trusted-domain SIDs.
- **ldap** — searches `(objectSid=<binary SID>)` on a DC. Also returns DN and objectClass. Supports LDAPS.

Authentication follows the usual Impacket conventions: password, `-hashes`, `-k` / `-aesKey`.

## Install

```
pip install -r requirements.txt
```

## Usage

```
python "impacket's/sid2sam.py" corp.local/jdoe:'Passw0rd!'@dc01.corp.local S-1-5-21-111-222-333-1104
python "impacket's/sid2sam.py" corp.local/jdoe@10.0.0.10 -hashes :<NTHASH> -file sids.txt
python "impacket's/sid2sam.py" corp.local/jdoe:pass@dc01 -rids 500,512,1104-1120
python "impacket's/sid2sam.py" corp.local/jdoe@dc01.corp.local -k -no-pass -method ldap S-1-5-21-...-1104
python "impacket's/sid2sam.py" corp.local/jdoe:pass@dc01 -method ldap -ldaps -json -o out.json S-1-5-21-...-512
```

Run with no arguments for full help.

## Disclaimer

For authorized security testing only.
