from pathlib import Path
from xml.etree import ElementTree as ET

HERE = Path(__file__).resolve().parent
model = ET.Element('mxGraphModel', {'dx':'1360', 'dy':'750', 'grid':'0', 'page':'1', 'pageWidth':'1360', 'pageHeight':'750', 'background':'#FFFFFF', 'adaptiveColors':'auto'})
root = ET.SubElement(model, 'root')
ET.SubElement(root, 'mxCell', {'id':'0'})
ET.SubElement(root, 'mxCell', {'id':'1', 'parent':'0'})
NAVY, BLUE, TEAL = '#17335A', '#2369A6', '#087B83'
PALEBLUE, PALETEAL = '#E4F1FC', '#E3F6F5'
STROKEBLUE, STROKETEAL = '#70B4E8', '#65C2C7'

def shape(name, x, y, w, h, fill, stroke, radius=10):
    style=f'rounded=1;arcSize={radius};html=0;fillColor={fill};strokeColor={stroke};strokeWidth=1.5;'
    c=ET.SubElement(root,'mxCell',{'id':name,'value':'','vertex':'1','parent':'1','style':style})
    ET.SubElement(c,'mxGeometry',{'x':str(x),'y':str(y),'width':str(w),'height':str(h),'as':'geometry'})

def text(name, x, y, w, h, value, size=20, color=NAVY, bold=False, align='left'):
    style=f'text;html=0;whiteSpace=wrap;overflow=hidden;align={align};verticalAlign=middle;spacing=0;fontFamily=Arial;fontSize={size};fontColor={color};fontStyle={1 if bold else 0};strokeColor=none;fillColor=none;'
    c=ET.SubElement(root,'mxCell',{'id':name,'value':value,'vertex':'1','parent':'1','style':style})
    ET.SubElement(c,'mxGeometry',{'x':str(x),'y':str(y),'width':str(w),'height':str(h),'as':'geometry'})

def edge(name, source, target, ey=.5, iy=.5, vertical=False, color='#164E78'):
    ends=(f'exitX={ey};exitY=1;entryX=0.5;entryY=0;' if vertical else f'exitX=1;exitY={ey};entryX=0;entryY={iy};')
    style=f'edgeStyle=orthogonalEdgeStyle;rounded=1;html=0;jettySize=auto;strokeColor={color};strokeWidth=2;endArrow=block;endFill=1;endSize=7;{ends}'
    c=ET.SubElement(root,'mxCell',{'id':name,'edge':'1','parent':'1','source':source,'target':target,'style':style})
    ET.SubElement(c,'mxGeometry',{'relative':'1','as':'geometry'})

for side,y in [('a',24),('b',389)]:
    letter=side.upper()
    shape('signer-'+side,18,y,180,315,PALEBLUE,STROKEBLUE)
    text('signer-title-'+side,32,y+12,150,29,'Signer '+letter,23,NAVY,True)
    for key,ky,color in [('ksk',y+54,BLUE),('zsk',y+106,TEAL)]:
        shape(key+'-'+side,37,ky,142,42,color,color)
        text(key+'-text-'+side,45,ky+4,126,31,key.upper()+'_'+letter,20,'#FFFFFF',True,'center')
    text('examples-title-'+side,32,y+168,150,25,'Assigned RRsets',18,BLUE,True)
    for key,ky,value in [('dnskey',y+199,'DNSKEY RRset'),('data',y+252,'Data RRsets')]:
        shape(key+'-example-'+side,32,ky,152,40,'#F4F8FC','#B9D5E8')
        text(key+'-example-text-'+side,42,ky+4,132,31,value,17,NAVY,True)

    shape('rr-panel-'+side,244,y,355,145,PALEBLUE,STROKEBLUE)
    text('rr-heading-'+side,260,y+9,326,29,'RRset verification  /  '+letter,21,NAVY,True)
    for key,ky,value in [('dnskey',y+45,'DNSKEY RRSIG  •  assigned KSK'),('data',y+94,'Each data RRset  •  eligible ZSK')]:
        shape('rr-'+key+'-'+side,259,ky,325,40,'#F8FBFE','#B7D5EC')
        text('rr-'+key+'-text-'+side,270,ky+5,302,30,value,17,NAVY,True)

    shape('challenge-panel-'+side,244,y+170,355,145,PALETEAL,STROKETEAL)
    text('challenge-heading-'+side,260,y+179,326,29,'Fresh TXT challenges  /  '+letter,21,NAVY,True)
    for key,ky,value in [('ksk',y+215,'KSK: RRSIG + nonce / age'),('zsk',y+264,'ZSK: RRSIG + nonce / age')]:
        shape('challenge-'+key+'-'+side,259,ky,325,40,'#F7FDFC','#A9DCDD')
        text('challenge-'+key+'-text-'+side,270,ky+5,302,30,value,17,NAVY,True)

    shape('witness-'+side,645,y+67,195,184,'#EDF6FD',STROKEBLUE)
    text('witness-heading-'+side,659,y+76,166,51,'Signer '+letter+'\nwitness root',19,NAVY,True)
    for key,ky,value in [('rr',y+137,'RRset evidence'),('txt',y+171,'Challenge evidence'),('hash',y+205,'Candidate binding')]:
        shape('witness-'+key+'-'+side,658,ky,169,27,'#F9FCFF','#BCD9EE')
        text('witness-'+key+'-text-'+side,666,ky+1,153,24,value,15,NAVY)

    shape('receipt-'+side,880,y+99,180,122,'#E4F1FC',STROKEBLUE)
    text('receipt-heading-'+side,895,y+109,151,48,'Signer '+letter+'\nsigned receipt',19,NAVY,True)
    text('receipt-body-'+side,895,y+161,151,47,'Candidate + witness\ncommitments',16,NAVY)
    edge('signer-rr-'+side,'signer-'+side,'rr-panel-'+side,.22,.5)
    edge('signer-txt-'+side,'signer-'+side,'challenge-panel-'+side,.78,.5)
    edge('rr-witness-'+side,'rr-panel-'+side,'witness-'+side,.5,.25)
    edge('txt-witness-'+side,'challenge-panel-'+side,'witness-'+side,.5,.75)
    edge('witness-receipt-'+side,'witness-'+side,'receipt-'+side)

shape('gate',1110,242,230,195,'#E8F6E9','#65AB77')
text('gate-heading',1124,253,201,32,'Final release gate',21,'#14562B',True)
for key,gy,value in [('a',294,'Signer A receipt valid'),('b',335,'Signer B receipt valid'),('policy',376,'Required checks pass')]:
    shape('gate-'+key,1125,gy,200,31,'#FAFEFA','#A4D3AD')
    text('gate-'+key+'-text',1135,gy+2,179,26,value,16,NAVY)
edge('receipt-a-gate','receipt-a','gate',.5,.2)
edge('receipt-b-gate','receipt-b','gate',.5,.8)

shape('pass',1106,501,105,62,'#E3F7EB','#58AE7D')
text('pass-text',1111,510,95,43,'PASS\nCOMMIT',18,'#145C39',True,'center')
shape('fail',1234,501,105,62,'#FFF0E3','#D69B6B')
text('fail-text',1239,510,95,43,'FAIL\nABORT',18,'#8B4E22',True,'center')
edge('gate-pass','gate','pass',ey=.25,vertical=True,color='#278253')
edge('gate-fail','gate','fail',ey=.8,vertical=True,color='#B86C2E')

ET.ElementTree(model).write(HERE/'signer-rrset-coverage.drawio',encoding='utf-8',xml_declaration=True)
