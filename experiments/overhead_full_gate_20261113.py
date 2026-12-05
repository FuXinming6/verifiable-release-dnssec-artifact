"""Build and check a fresh two-signer software VR gate for overhead experiments.

Temporary DNSSEC and receipt keys never enter the public result bundle.
The caller is responsible for timing baseline, commit and authority loading.
"""
import base64, hashlib, secrets, subprocess, time
from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

import dns.dnssec, dns.name, dns.rdatatype, dns.zone
from cryptography.hazmat.primitives.asymmetric import rsa
from dnssec_key_challenges import create_challenges, bind_proofs_into_witnesses
from run_live_zone_receipt_gate import build_candidate, check_candidate, zone_signature_proof
from methods.verifiable_release_v2 import generate_rsa_private, authorize_attestation_key, make_receipt

ORIGIN='ms.lab.test.'

def command(args):
    p=subprocess.run(args, text=True, capture_output=True, timeout=60)
    if p.returncode: raise RuntimeError(f'{args[0]}: {p.stderr}')
    return p.stdout

def private_bind(path):
    rows=dict(line.split(': ',1) for line in path.read_text().splitlines() if ': ' in line)
    val=lambda name:int.from_bytes(base64.b64decode(rows[name]),'big')
    return rsa.RSAPrivateNumbers(val('Prime1'),val('Prime2'),val('PrivateExponent'),val('Exponent1'),val('Exponent2'),val('Coefficient'),rsa.RSAPublicNumbers(val('PublicExponent'),val('Modulus'))).private_key()

def create_fixture(root, delegation=False):
    root=Path(root);artifacts={}; old_artifacts={}; assignments={};ds={};keys={}; signing={}
    for signer in ('A','B'):
        sub=root/signer;sub.mkdir(mode=0o700)
        unsigned=sub/'unsigned.zone';unsigned.write_text('$TTL 300\n@ IN SOA ns.ms.lab.test. hostmaster.ms.lab.test. 1 3600 600 1209600 300\n@ IN NS ns.ms.lab.test.\nns IN A 192.0.2.53\nwww IN A 192.0.2.20\n'+('child IN NS ns.child.ms.lab.test.\nns.child IN A 192.0.2.22\nchild IN DS 1234 8 2 '+'11'*32+'\n' if delegation else ''))
        for flags in ([],['-f','KSK']):
            command(['dnssec-keygen','-q',*flags,'-a','RSASHA256','-b','2048','-n','ZONE','-K',str(sub),ORIGIN])
        old=sub/'old.zone';command(['dnssec-signzone','-S','-q','-o',ORIGIN,'-K',str(sub),'-f',str(old),str(unsigned)])
        command(['dnssec-verify','-q','-o',ORIGIN,str(old)]);old_artifacts[signer]=old.read_bytes()
        unsigned.write_text(unsigned.read_text().replace(' 1 3600',' 2 3600').replace('192.0.2.20','192.0.2.21'))
        signed=sub/'signed.zone';command(['dnssec-signzone','-S','-q','-o',ORIGIN,'-K',str(sub),'-f',str(signed),str(unsigned)])
        command(['dnssec-verify','-q','-o',ORIGIN,str(signed)])
        artifacts[signer]=signed.read_bytes();z=dns.zone.from_text(artifacts[signer].decode(),origin=ORIGIN,relativize=False)
        dskeys=z.get_rdataset(dns.name.from_text(ORIGIN),dns.rdatatype.DNSKEY);keys[signer]={};signing[signer]={'key_records':[]};assignments[signer]=[]
        for k in dskeys:
            tag=dns.dnssec.key_id(k);matches=list(sub.glob(f'Kms.lab.test.+008+{tag:05}.private'))
            if len(matches)!=1 or str(tag) in keys[signer]:raise ValueError('ambiguous DNSSEC key')
            keys[signer][str(tag)]=private_bind(matches[0]);assignments[signer].append(tag)
            signing[signer]['key_records'].append({'keytag':tag,'algorithm':int(k.algorithm),'cka_id':str(tag)})
            if int(k.flags)==257:ds[signer]=str(dns.dnssec.make_ds(ORIGIN,k,'SHA256')).upper()
        assignments[signer].sort()
    if len(set(assignments['A']) & set(assignments['B'])):raise ValueError('cross-signer key tag collision; retry new fixture')
    parent=root/'parent';parent.mkdir(mode=0o700);unsigned=parent/'unsigned.zone'
    unsigned.write_text('$TTL 300\n@ IN SOA ns.lab.test. hostmaster.lab.test. 1 3600 600 1209600 300\n@ IN NS ns.lab.test.\nns IN A 192.0.2.54\nms IN NS ns.ms.lab.test.\nns.ms IN A 192.0.2.53\n'+''.join('ms IN DS '+ds[s]+'\n' for s in ('A','B')))
    for flags in ([],['-f','KSK']):command(['dnssec-keygen','-q',*flags,'-a','RSASHA256','-b','2048','-n','ZONE','-K',str(parent),'lab.test.'])
    signed=parent/'signed.zone';command(['dnssec-signzone','-S','-q','-o','lab.test.','-K',str(parent),'-f',str(signed),str(unsigned)])
    command(['dnssec-verify','-q','-o','lab.test.',str(signed)]);parent_zone=signed.read_bytes()
    parent_parsed=dns.zone.from_text(parent_zone.decode(),origin='lab.test.',relativize=False)
    published={str(v).upper() for v in parent_parsed.get_rdataset(dns.name.from_text(ORIGIN),dns.rdatatype.DS)}
    if published!=set(ds.values()):raise ValueError('parent DS mismatch')
    authority=generate_rsa_private(); receipt_keys={s:generate_rsa_private() for s in ('A','B')}
    auth={s:authorize_attestation_key(signer=s,zone=ORIGIN,authority_private=authority,attestation_public=receipt_keys[s].public_key(),valid_from_epoch=1,valid_until_epoch=10) for s in ('A','B')}
    return {'artifacts':artifacts,'old_artifacts':old_artifacts,'parent_zone':parent_zone,'assignments':assignments,'ds':ds,'keys':keys,'signing':signing,'authority':authority,'receipt_keys':receipt_keys,'auth':auth}

def exercise(f):
    start=time.perf_counter_ns(); artifacts=f['artifacts'];assign=f['assignments'];ds=f['ds']
    proofs={s:zone_signature_proof(artifacts[s],s,ORIGIN,assign[s]) for s in ('A','B')};proof_done=time.perf_counter_ns()
    # The parent is signed and checked during fixture preparation, not served live.
    c=build_candidate(artifacts=artifacts,artifact_proofs=proofs,signer_ds=ds,stage_evidence={'published_ds':sorted(ds.values()),'parent_zone_sha256':hashlib.sha256(f['parent_zone']).hexdigest()},nonces={s:secrets.token_hex(32) for s in ('A','B')},key_assignments=assign,key_challenge_nonces={s:{str(t):secrets.token_hex(32) for t in assign[s]} for s in ('A','B')},dnskey_challenge_required=True,epoch=2)
    with patch('dnssec_key_challenges._SoftHSMKey',side_effect=lambda s,p,k:f['keys'][s][k]):
        c['dnskey_challenge_proofs']=create_challenges(c,f['signing'],artifacts,{'A':'unused','B':'unused'})
    bind_proofs_into_witnesses(c);challenge_done=time.perf_counter_ns();receipts={}
    for s in ('A','B'):
        rec=make_receipt(signer=s,zone=ORIGIN,epoch=c['epoch'],model=c['model'],projection_hash=c['projection_hash'],content_hash=c['content_hash'],nonce=c['challenge_nonces'][s],assignment_hash=c['assignment_hashes'][s],witness_root_value=c['witness_roots'][s],witness_count=c['witness_counts'][s],authorization=f['auth'][s],attestation_private=f['receipt_keys'][s])
        receipts[s]={'authorization':asdict(f['auth'][s]),'receipt':rec}
    receipt_done=time.perf_counter_ns();errors=check_candidate(c,receipts,f['authority'].public_key(),artifacts=artifacts,require_dnskey_challenges=True)
    if errors:raise ValueError('gate rejected healthy fixture: '+str(errors))
    end=time.perf_counter_ns()
    return {'rrset_ms':(proof_done-start)/1e6,'challenge_and_binding_ms':(challenge_done-proof_done)/1e6,'receipt_sign_ms':(receipt_done-challenge_done)/1e6,'gate_recheck_ms':(end-receipt_done)/1e6,'gate_total_ms':(end-start)/1e6,'candidate_hash':c['content_hash'],'witness_counts':c['witness_counts']}
