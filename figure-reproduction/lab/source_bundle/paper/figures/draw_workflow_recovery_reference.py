from pathlib import Path
from xml.etree import ElementTree as ET
import json

HERE = Path(__file__).resolve().parent
LAB = next(p for p in HERE.parents if p.name == 'lab')
DATA = json.loads((LAB / 'experiments/results/20261027T131200Z/semantic_f67/knot_fault_semantic_f67_r5_retry01/knot_publication_faults.json').read_text(encoding='utf-8'))
OLD = DATA['preimage_www_a']['A']
NEW = DATA['candidate_www_a']['A']
assert DATA['all_expected'] and DATA['final_environment_zone_hashes_restored']
assert DATA['repetitions_per_fault'] == 5
for kind in ('F6','F7'):
    cases = [v for k,v in DATA['cases'].items() if k.startswith(kind+'_')]
    assert len(cases) == 5
    for case in cases:
        assert case['www_a_answers_at_fault']['A']['www_a'] == [NEW]
        assert case['www_a_answers_at_fault']['B']['www_a'] == [OLD if kind == 'F6' else NEW]
        assert case['recovery']['passed']
        for side in ('A','B'):
            assert case['www_a_answers_after_recovery'][side]['www_a'] == [NEW]
            check=case['recovery']['live_service'][side]['child']
            assert check['rcode']=='NOERROR' and check['ad'] and OLD in check['raw']

NAVY='#11345A'; BLUE='#28638C'; TEAL='#087C80'; AMBER='#AA641E'
LINE='#95B8CF'; PALE='#EAF3F9'; LIGHT='#F9FCFE'; GREEN='#DEF4F1'; ORANGE='#FFF0DD'

class Figure:
    def __init__(self,w,h):
        self.m=ET.Element('mxGraphModel',{'dx':str(w),'dy':str(h),'grid':'0','page':'1','pageWidth':str(w),'pageHeight':str(h),'background':'#FFFFFF','adaptiveColors':'auto'})
        self.root=ET.SubElement(self.m,'root')
        ET.SubElement(self.root,'mxCell',{'id':'0'}); ET.SubElement(self.root,'mxCell',{'id':'1','parent':'0'})
        self.ids={'0','1'}
    def box(self,id,x,y,w,h,fill=PALE,stroke=LINE,diamond=False):
        assert id not in self.ids; self.ids.add(id)
        style=(('rhombus;' if diamond else 'rounded=1;arcSize=8;')+f'html=0;fillColor={fill};strokeColor={stroke};strokeWidth=1.5;')
        c=ET.SubElement(self.root,'mxCell',{'id':id,'value':'','vertex':'1','parent':'1','style':style})
        ET.SubElement(c,'mxGeometry',{'x':str(x),'y':str(y),'width':str(w),'height':str(h),'as':'geometry'})
    def text(self,id,x,y,w,h,value,size=19,bold=False,align='left',color=NAVY):
        assert id not in self.ids; self.ids.add(id)
        style=f'text;html=0;whiteSpace=wrap;overflow=hidden;align={align};verticalAlign=middle;spacing=0;fontFamily=Georgia;fontSize={size};fontColor={color};fontStyle={1 if bold else 0};strokeColor=none;fillColor=none;'
        c=ET.SubElement(self.root,'mxCell',{'id':id,'value':value,'vertex':'1','parent':'1','style':style})
        ET.SubElement(c,'mxGeometry',{'x':str(x),'y':str(y),'width':str(w),'height':str(h),'as':'geometry'})
    def edge(self,id,source,target,ex=1,ey=.5,ix=0,iy=.5,color=BLUE):
        assert id not in self.ids and source in self.ids and target in self.ids; self.ids.add(id)
        style=f'edgeStyle=orthogonalEdgeStyle;rounded=1;html=0;jettySize=auto;strokeColor={color};strokeWidth=2;endArrow=block;endFill=1;endSize=7;exitX={ex};exitY={ey};entryX={ix};entryY={iy};'
        c=ET.SubElement(self.root,'mxCell',{'id':id,'edge':'1','parent':'1','source':source,'target':target,'style':style})
        ET.SubElement(c,'mxGeometry',{'relative':'1','as':'geometry'})
    def save(self,name): ET.ElementTree(self.m).write(HERE/name,encoding='utf-8',xml_declaration=True)

def workflow():
    d=Figure(1380,550)
    d.box('candidate',18,177,178,190)
    d.text('candidate-heading',32,190,150,31,'Candidate',21,True)
    d.box('candidate-items',31,229,152,120,LIGHT,LINE)
    d.text('candidate-body',42,237,132,105,'Zone and DNSKEY\nSigner assignment\nEpoch and policy',17)
    for side,y in [('a',18),('b',318)]:
        letter=side.upper()
        d.box('signer-'+side,243,y,205,213,'#E2F5F6','#73C3C6')
        d.text('signer-heading-'+side,257,y+11,176,31,'Signer '+letter,22,True)
        for key,cy,value in [('rr',y+52,'Signed RRsets\nfor signer '+letter),('txt',y+126,'Fresh TXT challenge\nfor each assigned key')]:
            d.box('signer-'+key+'-'+side,257,cy,177,60,LIGHT,LINE)
            d.text('signer-'+key+'-text-'+side,264,cy+4,163,52,value,17,False,'center')
        d.box('evidence-'+side,488,y+26,186,190)
        d.text('evidence-heading-'+side,501,y+35,160,27,'Evidence from '+letter,19,True)
        for key,cy,value in [('rr',y+69,'RRset signatures'),('txt',y+111,'TXT signatures'),('receipt',y+153,'Signed receipt')]:
            d.box('evidence-'+key+'-'+side,501,cy,160,35,LIGHT,LINE)
            d.text('evidence-'+key+'-text-'+side,506,cy+2,150,31,value,16,False,'center')
        d.edge('candidate-signer-'+side,'candidate','signer-'+side,ey=.25 if side=='a' else .75)
        d.edge('signer-evidence-'+side,'signer-'+side,'evidence-'+side)
    d.box('engine',721,112,285,327)
    d.text('engine-heading',737,124,253,33,'Release engine',23,True)
    d.text('engine-subheading',737,157,253,25,'Verification and policy',17)
    for key,yy,value in [('rr',193,'Verify RRset coverage\nand key roles'),('txt',265,'Verify fresh per-key\nTXT challenges'),('policy',337,'Check model, parent DS\nand authorized receipts')]:
        d.box('engine-'+key,737,yy,252,60,LIGHT,LINE)
        d.text('engine-'+key+'-text',749,yy+5,228,50,value,17)
    d.edge('a-engine','evidence-a','engine',iy=.22)
    d.edge('b-engine','evidence-b','engine',iy=.78)
    d.box('decision',1041,224,98,98,'#F7FBFE',NAVY,True)
    d.text('decision-text',1052,239,76,70,'All\npass?',18,True,'center')
    d.edge('engine-decision','engine','decision')
    d.box('commit',1181,180,172,81,GREEN,TEAL)
    d.text('commit-text',1190,189,153,63,'COMMIT\nRelease candidate',18,True,'center',TEAL)
    d.box('abort',1181,325,172,81,ORANGE,AMBER)
    d.text('abort-text',1190,334,153,63,'ABORT\nRetain prior epoch',18,True,'center',AMBER)
    d.edge('decision-commit','decision','commit',ey=.25,color=TEAL)
    d.edge('decision-abort','decision','abort',ex=.5,ey=1,ix=0,iy=.5,color=AMBER)
    d.save('vr-workflow-reference.drawio')

def recovery():
    d=Figure(1370,520)
    headers=[(205,210,'PROCESS EXIT'),(466,235,'RECOVERY ACTION'),(752,230,'AUTHORITIES'),(1033,300,'RESOLVER OBSERVATION')]
    for i,(x,w,h) in enumerate(headers): d.text('head-'+str(i),x,18,w,35,h,18,True,'center')
    for kind,y in [('f6',75),('f7',292)]:
        d.box(kind+'-label',18,y,150,175,PALE,PALE)
        d.text(kind+'-name',32,y+10,122,33,kind.upper()+'  (5/5)',22,True)
        d.text(kind+'-legend',32,y+48,122,112,'OLD\n'+OLD+'\nNEW\n'+NEW,17,False,'left',BLUE)
        for key,x,w in [('exit',205,210),('recovery',466,235),('authority',752,230),('resolver',1033,300)]:
            d.box(kind+'-'+key,x,y,w,175,LIGHT,LINE)
        exit_text='A: NEW\nB: OLD\nA reloaded; B pending' if kind=='f6' else 'A: NEW\nB: NEW\nACK not persisted'
        action_text='Install B\nReload A and B\nPersist ACK' if kind=='f6' else 'Match both hashes\nPersist ACK\nNo file reinstall'
        d.text(kind+'-exit-text',219,y+17,182,139,exit_text,19,False,'center')
        d.text(kind+'-recovery-text',479,y+17,209,139,action_text,19,False,'center')
        d.text(kind+'-authority-text',765,y+17,204,139,'A: NEW\nB: NEW\nDirect queries',19,False,'center',TEAL)
        d.text(kind+'-resolver-text',1045,y+17,276,139,'A and B: OLD (cached)\n'+OLD+'\nNOERROR + AD',18,False,'center')
        for i,(a,b) in enumerate([('exit','recovery'),('recovery','authority'),('authority','resolver')]): d.edge(kind+'-edge-'+str(i),kind+'-'+a,kind+'-'+b)
    d.save('f6-f7-reference.drawio')

workflow()
recovery()
