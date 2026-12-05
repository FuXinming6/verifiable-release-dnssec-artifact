"""Paired single-host software experiment; no production services are touched."""
import argparse, hashlib, json, os, random, socket, statistics, subprocess, tempfile, time
from pathlib import Path
import dns.dnssec, dns.flags, dns.message, dns.name, dns.query, dns.rdatatype, dns.rcode, dns.zone
import overhead_full_gate_20261113 as vr
from methods.release_transaction import ReleaseStore

def run(argv):
    p=subprocess.run(argv,capture_output=True,text=True,timeout=30)
    if p.returncode:raise RuntimeError(f'{argv[0]}: {p.stderr}')
    return p.stdout

def free_port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]

def query(port, candidate):
    m=dns.message.make_query('www.ms.lab.test.','A',want_dnssec=True)
    a=dns.query.udp(m,'127.0.0.1',port=port,timeout=2)
    if a.rcode()!=dns.rcode.NOERROR or not (a.flags & dns.flags.AA):raise ValueError('unexpected authoritative status')
    addresses=[r.address for rr in a.answer if rr.rdtype==dns.rdatatype.A for r in rr]
    signatures=[rr for rr in a.answer if rr.rdtype==dns.rdatatype.RRSIG and rr.covers==dns.rdatatype.A]
    data=[rr for rr in a.answer if rr.rdtype==dns.rdatatype.A]
    if len(signatures)!=1 or len(data)!=1 or len(addresses)!=1:raise ValueError('missing A or RRSIG')
    zone=dns.zone.from_text(candidate.decode(),origin=vr.ORIGIN,relativize=False)
    origin=dns.name.from_text(vr.ORIGIN);keyset=zone.get_rdataset(origin,dns.rdatatype.DNSKEY)
    dns.dnssec.validate(data[0],signatures[0],{origin:keyset},origin=origin)
    return addresses[0]

def authority(base,signer,zone,candidate):
    p=base/signer;p.mkdir();(p/'run').mkdir();(p/'storage').mkdir();(p/'zones').mkdir()
    active=p/'zones/active.zone';active.write_bytes(zone);port=free_port();sock=p/'run/control.sock';conf=p/'knot.conf'
    conf.write_text(f'''server:\n  rundir: "{p}/run"\n  listen: 127.0.0.1@{port}\n  udp-workers: 1\n  tcp-workers: 1\n  background-workers: 1\ncontrol:\n  listen: "{sock}"\ndatabase:\n  storage: "{p}/storage"\nlog:\n  - target: stdout\n    any: info\nzone:\n  - domain: {vr.ORIGIN}\n    file: "{active}"\n    zonefile-load: whole\n''')
    log=(p/'knot.log').open('w');proc=subprocess.Popen(['knotd','-c',str(conf)],stdout=log,stderr=subprocess.STDOUT)
    try:
        for _ in range(100):
            if proc.poll() is not None:raise RuntimeError('Knot exited during startup')
            try:
                if query(port,candidate)=='192.0.2.20':break
            except Exception:pass
            time.sleep(.05)
        else:raise TimeoutError('old zone not served')
    except BaseException:
        proc.terminate();proc.wait(timeout=5);log.close();raise
    return {'active':active,'port':port,'sock':sock,'conf':conf,'proc':proc,'log':log}

def trial(f,arm,trialroot,out):
    servers=[]
    try:
        for s in ('A','B'):servers.append(authority(trialroot,s,f['old_artifacts'][s],f['artifacts'][s]))
        store=ReleaseStore(trialroot/'state');store.publish({'epoch':1,'zone':vr.ORIGIN},verify_candidate=lambda _:True)
        start=time.perf_counter_ns()
        for s in ('A','B'):run(['dnssec-verify','-q','-o',vr.ORIGIN,str(out/f'candidate-{s}.zone')])
        run(['dnssec-verify','-q','-o','lab.test.',str(out/'parent.zone')]);baseline_end=time.perf_counter_ns()
        gate=vr.exercise(f) if arm=='vr' else None;gate_end=time.perf_counter_ns()
        record={'epoch':2,'zone':vr.ORIGIN,'zone_hashes':{s:hashlib.sha256(f['artifacts'][s]).hexdigest() for s in ('A','B')}}
        if gate:record['candidate_hash']=gate['candidate_hash']
        decision=store.publish(record,verify_candidate=lambda _:True)
        if decision['state']!='COMMITTED':raise ValueError('local commit failed')
        committed=time.perf_counter_ns()
        answers={}
        for s,sv in zip(('A','B'),servers):
            new=sv['active'].with_suffix('.next');new.write_bytes(f['artifacts'][s]);os.replace(new,sv['active'])
            run(['knotc','-c',str(sv['conf']),'-s',str(sv['sock']),'zone-reload',vr.ORIGIN])
            deadline=time.monotonic()+10
            while time.monotonic()<deadline:
                try:
                    answer=query(sv['port'],f['artifacts'][s])
                    if answer=='192.0.2.21':break
                except Exception:pass
                time.sleep(.01)
            else:raise TimeoutError('new signed answer not observed')
            answers[s]=answer
        end=time.perf_counter_ns()
        return {'arm':arm,'baseline_checks_ms':(baseline_end-start)/1e6,'vr_gate_ms':(gate_end-baseline_end)/1e6,'local_commit_ms':(committed-gate_end)/1e6,'authority_install_load_ms':(end-committed)/1e6,'total_ms':(end-start)/1e6,'answers':answers,'gate':gate}
    finally:
        for s in servers:
            s['proc'].terminate()
            try:s['proc'].wait(timeout=5)
            except subprocess.TimeoutExpired:s['proc'].kill();s['proc'].wait()
            s['log'].close()

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--out',required=True);ap.add_argument('--pairs',type=int,default=10);args=ap.parse_args()
    out=Path(args.out).resolve();out.mkdir(parents=True,exist_ok=False);rng=random.Random(20261113);rows=[]
    with tempfile.TemporaryDirectory(prefix='vr-paired-overhead-',dir='/var/tmp') as td:
        root=Path(td);f=vr.create_fixture(root)
        for s in ('A','B'):(out/f'candidate-{s}.zone').write_bytes(f['artifacts'][s]);(out/f'old-{s}.zone').write_bytes(f['old_artifacts'][s])
        (out/'parent.zone').write_bytes(f['parent_zone'])
        for pair in range(1,args.pairs+1):
            order=['baseline','vr'];rng.shuffle(order)
            for arm in order:
                with tempfile.TemporaryDirectory(prefix='trial-',dir=td) as t:
                    row=trial(f,arm,Path(t),out);row['pair']=pair;row['order']=order.index(arm)+1;rows.append(row)
                    (out/'trials.json').write_text(json.dumps(rows,indent=2)+'\n')
        metadata={'scope':'single WSL2 host; two software signers; signed local parent fixture; no live parent or resolver; local state store followed by sequential two Knot authorities; process startup and fixture/key provisioning excluded; baseline is DNSSEC verification, not equivalent VR safety policy; state-store commit accepts previously checked result','pairs':args.pairs,'order_seed':20261113,'candidate_sha256':{s:hashlib.sha256(f['artifacts'][s]).hexdigest() for s in ('A','B')},'parent_sha256':hashlib.sha256(f['parent_zone']).hexdigest()}
        (out/'metadata.json').write_text(json.dumps(metadata,indent=2)+'\n')
    for arm in ('baseline','vr'):
        vals=[r['total_ms'] for r in rows if r['arm']==arm];print(arm,'n',len(vals),'median_ms',round(statistics.median(vals),3),'range_ms',round(min(vals),3),round(max(vals),3))
if __name__=='__main__':main()
