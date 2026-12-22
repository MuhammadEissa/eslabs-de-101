(()=>{
const R=matchMedia('(prefers-reduced-motion: reduce)'),D=document,M='#53f5b0',V='#8979ff',L='#a99cff',P='#f3f6f2',G='#bdc9d5',N='#2c3a4d',I='#081525';
D.documentElement.classList.add('js');
const io=new IntersectionObserver(es=>es.forEach(e=>{if(e.isIntersecting){e.target.classList.add('on');io.unobserve(e.target)}}),{rootMargin:'0px 0px -8% 0px'});
D.querySelectorAll('.rv').forEach(e=>io.observe(e));
const tr=D.querySelector('.track');const ds=[...D.querySelectorAll('.track details')];
const sc=()=>{const r=tr.getBoundingClientRect(),y=innerHeight*.62;tr.style.setProperty('--p',Math.max(0,Math.min(1,(y-r.top)/r.height)));ds.forEach(d=>d.classList.toggle('on',d.getBoundingClientRect().top+30<y))};
addEventListener('scroll',sc,{passive:true});addEventListener('resize',sc);ds.forEach(d=>d.addEventListener('toggle',sc));sc();
let W,H,S,x;
const T=(s,X,Y,c,z=14,w=400,f='Inter',a='left')=>{x.font=`${w} ${Math.max(11,z*S)}px "${f}",sans-serif`;x.fillStyle=c;x.textAlign=a;x.fillText(s,X,Y)};
const rr=(X,Y,w,h,r)=>{x.beginPath();x.roundRect(X,Y,w,h,r)};
const cl=v=>Math.max(0,Math.min(1,v)),ez=v=>{v=cl(v);return v*v*(3-2*v)};
const rnd=i=>{const s=Math.sin(i*127.1+3.7)*43758.5453;return s-Math.floor(s)};
const scenes={
/* defence in depth: traffic meets five layers, nothing reaches the data */
cs101(t){const n=['Perimeter','Network','Identity','Endpoint','Data'],x0=W*.17,g=W*.178,top=H*.13,bh=H*.68;
 const fl=[0,0,0,0,0],dots=[];for(let i=0;i<26;i++){const cyc=5.2,k=(t+i*cyc/26*1.0)/cyc,j=Math.floor(k),u=k-j,id=i*31+j*7,st=Math.min(3,Math.floor(rnd(id)*4.6)),y=top+bh*(.08+.84*rnd(id+.5)),xs=x0+g*st-6*S,tx=u*1.55,X=-10+(xs+10)*cl(tx);
  const hit=tx-1;if(hit>0&&hit<.22)fl[st]=Math.max(fl[st],1-hit/.22);dots.push([X,y,hit])}
 n.forEach((s,i)=>{const X=x0+g*i,w=i==4?g*.5:10*S;x.fillStyle=i==4?V:M;x.globalAlpha=i==4?1:.32+.68*fl[i];if(i==4){x.beginPath();x.moveTo(X,top+22*S);x.lineTo(X+w,top);x.lineTo(X+w,top+bh);x.lineTo(X,top+bh+22*S);x.closePath();x.fill()}else{rr(X,top,w,bh+10*S,3*S);x.fill()}x.globalAlpha=1;T(s,X+w/2,H*.93,i==4?L:P,15,600,'Inter','center')});
 dots.forEach(([X,y,h])=>{if(h<=0){x.fillStyle=P;x.beginPath();x.arc(X,y,4*S,0,7);x.fill();x.strokeStyle='rgba(243,246,242,.25)';x.lineWidth=2*S;x.beginPath();x.moveTo(X-22*S,y);x.lineTo(X-6*S,y);x.stroke()}else if(h<.3){x.strokeStyle=M;x.globalAlpha=1-h/.3;x.lineWidth=2*S;x.beginPath();x.arc(X,y,(4+h*70)*S,0,7);x.stroke();x.globalAlpha=1}})},
/* an intrusion moves host to host, then the responder cuts it off */
cs102(t){const c=t%11,n=[[.14,.24,'Phishing email','08:12'],[.42,.16,'Workstation','08:19'],[.36,.5,'VPN gateway','08:47'],[.68,.36,'File server','09:05'],[.86,.66,'Exfiltration','stopped']],e=[[0,1],[1,2],[2,3],[3,4]],p=n.map(a=>[a[0]*W,a[1]*H]);
 const ct=ez((c-6.4)/1.2),fade=1-ez((c-10.2)/.8);
 e.forEach(([a,b],i)=>{const u=ez((c-.6-i*1.35)/1.1)*(i==3?.55:1),A=p[a],B=p[b];x.lineWidth=2*S;x.strokeStyle=N;x.setLineDash([5*S,6*S]);x.beginPath();x.moveTo(...A);x.lineTo(...B);x.stroke();x.setLineDash([]);if(u>0){x.globalAlpha=fade*(1-ct*.65);x.strokeStyle=L;x.lineWidth=4*S;x.beginPath();x.moveTo(...A);x.lineTo(A[0]+(B[0]-A[0])*u,A[1]+(B[1]-A[1])*u);x.stroke();x.globalAlpha=1}});
 n.forEach((a,i)=>{const[X,Y]=p[i],hit=i==4?0:ez((c-(i?.6+(i-1)*1.35+1:.1))/.4)*fade,r=17*S;x.fillStyle=I;x.beginPath();x.arc(X,Y,r,0,7);x.fill();x.lineWidth=3*S;x.strokeStyle=N;x.stroke();if(hit){x.globalAlpha=hit;x.fillStyle=ct>.5?M:V;x.beginPath();x.arc(X,Y,r*.62,0,7);x.fill();if(ct>0){x.strokeStyle=M;x.globalAlpha=ct*fade;x.beginPath();x.arc(X,Y,r+9*S*ct,0,7);x.stroke()}x.globalAlpha=1}
  T(a[2],X,Y+50*S,P,15,600,'Inter','center')});
 const w=p[3],q=[(w[0]+p[4][0])/2+14*S,(w[1]+p[4][1])/2];if(ct>0){x.globalAlpha=ct*fade;x.strokeStyle=M;x.lineWidth=6*S;x.beginPath();x.moveTo(q[0]-22*S,q[1]+18*S);x.lineTo(q[0]+22*S,q[1]-18*S);x.stroke();x.globalAlpha=1}
 const X0=W*.07,X1=W*.93,Y=H*.84;x.strokeStyle=N;x.lineWidth=2*S;x.beginPath();x.moveTo(X0,Y);x.lineTo(X1,Y);x.stroke();const lab=['08:12 clicked','08:19 script','08:47 login','09:05 staging'];lab.forEach((s,i)=>{const k=ez((c-.4-i*1.35)/.4)*fade,X=X0+(X1-X0)*(.02+i*.235);x.globalAlpha=k;x.fillStyle=L;x.beginPath();x.arc(X,Y,6*S,0,7);x.fill();T(s,X-6*S,Y+28*S,G,13,400,'JetBrains Mono');x.globalAlpha=1});if(ct){x.globalAlpha=ct*fade;x.fillStyle=M;x.beginPath();x.arc(X1-6*S,Y,8*S,0,7);x.fill();T('09:21 contained',X1,Y-18*S,M,14,600,'JetBrains Mono','right');x.globalAlpha=1}},
/* risks move from inherent to residual as controls land */
grc101(t){const s=Math.min(W*.155,H*.148),X0=W*.17,Y0=H*.07,rs=[[4,4,2,3,'Phishing','MFA'],[3,4,3,1,'Data loss','Backups'],[4,2,1,2,'Late patching','Patch SLA'],[2,3,1,3,'Supplier outage','Exit plan'],[4,3,2,1,'Excess access','Access review']];
 for(let i=0;i<5;i++)for(let j=0;j<5;j++){const v=(i+1)*(j+1)/25;x.fillStyle=`rgba(137,121,255,${.06+v*.72})`;rr(X0+i*s+2,Y0+(4-j)*s+2,s-4,s-4,6*S);x.fill()}
 const c=t%13;let cap='Five risks, before controls';rs.forEach((r,k)=>{const u=ez((c-1.4-k*1.9)/1.1)*(1-ez((c-12)/.9)),i=r[0]+(r[2]-r[0])*u,j=r[1]+(r[3]-r[1])*u,X=X0+(i+.5)*s,Y=Y0+(4.5-j)*s-Math.sin(u*Math.PI)*16*S;if(c>1.4+k*1.9&&c<12)cap=`${r[4]}: ${r[5]} applied`;x.fillStyle=u>.6?M:P;x.beginPath();x.arc(X,Y,s*.25,0,7);x.fill();T('R'+(k+1),X,Y+5*S,I,14,700,'Inter','center')});
 T('Likelihood',X0+2.5*s,Y0+5*s+26*S,G,14,400,'Inter','center');x.save();x.translate(X0-16*S,Y0+2.5*s);x.rotate(-Math.PI/2);T('Impact',0,0,G,14,400,'Inter','center');x.restore();T(cap,X0,Y0+5*s+58*S,c>1.4&&c<12?M:P,17,600)},
/* a rule reads a log stream; matching events raise alerts */
de101(t){const E=[['4624 logon ok        teller.dxb04',0],['proc winword.exe     GMB-WS112',0],['dns  update.example  10.20.4.18',0],['proc powershell -enc GMB-WS207',1],['4624 logon ok        svc.backup',0],['4688 process         GMB-WS091',0],['http GET /portal     10.20.7.3',0],['4625 logon failed    ops.auh02',0],['proc rundll32 .tmp   GMB-SRV03',1],['dns  mail.example    10.20.4.9',0],['4634 logoff          teller.dxb04',0],['proc excel.exe       GMB-WS044',0],['4720 user created    GMB-DC01',1],['4624 logon ok        teller.shj11',0]],h=31*S,sp=t*.95,yR=H*.5,b=Math.floor(sp);
 let al=0;const n=E.length;for(let k=0;k<b+Math.ceil((H*.84-yR)/h);k++)if(k>=0&&E[k%n][1]&&(k-sp)*h+H*.84<yR)al++;
 x.save();x.beginPath();x.rect(0,0,W,H*.84);x.clip();for(let k=b-20;k<b+3;k++){const Y=H*.84+(k-sp)*h;if(Y<-h||Y>H*.9)continue;const q=((k%n)+n)%n,[s,m]=E[q],past=Y<yR,tm='09:'+String(10+(((k%50)+50)%50));const a=past?Math.max(.14,Y/yR*.75):.62;if(m&&past){x.globalAlpha=Math.max(.3,Y/yR);x.fillStyle=M;rr(18*S,Y-21*S,W-36*S,h-3*S,5*S);x.fill();T(tm+'  '+s,30*S,Y-2*S,I,14.5,600,'JetBrains Mono')}else{x.globalAlpha=a;T(tm+'  '+s,30*S,Y-2*S,P,14.5,400,'JetBrains Mono')}x.globalAlpha=1}x.restore();
 x.fillStyle=V;x.fillRect(0,yR-1.5*S,W,3*S);x.fillStyle=V;rr(W-128*S,yR-16*S,110*S,32*S,6*S);x.fill();T('Sigma rule',W-73*S,yR+5*S,I,14.5,700,'Inter','center');
 x.fillStyle=I;x.fillRect(0,H*.86,W,H*.14);T((1200+b).toLocaleString('en')+' events read',30*S,H*.945,G,16,500);T(al+' alerts raised',W-30*S,H*.945,M,16,700,'Inter','right')}};

Object.assign(scenes,{
/* one character changes, the whole hash changes (real SHA-256 values) */
cs101b(t){const A=['Pay 100 AED','Pay 900 AED'],Z=["f3c6a64010aa2ee42f033adfd500a7eccf66d9897cf49868bc293e7bb4e7901f", "dbc900fb35f9afd587c45af529dfe949478d8c71dc9acbb025d862db35153d61"],c=t%8,k=c<4?0:1,u=cl((c%4)/1.3),m=A[k];rr(W*.07,H*.1,W*.86,H*.2,10*S);x.fillStyle=I;x.fill();T('Message',W*.11,H*.165,G,14);x.font=`600 ${24*S}px "JetBrains Mono"`;const cw=x.measureText('M').width;[...m].forEach((ch,i)=>T(ch,W*.11+i*cw,H*.25,i==4?(k?M:L):P,24,600,'JetBrains Mono'));
 x.strokeStyle=V;x.lineWidth=3*S;x.beginPath();x.moveTo(W/2,H*.33);x.lineTo(W/2,H*.42);x.stroke();T('SHA-256',W/2+16*S,H*.39,L,15,600);
 const g=W*.86/16,o=Z[1-k],n=Z[k];for(let i=0;i<64;i++){const on=u*1.25>(i/64)+.05,ch=on?n[i]:(u>0&&u*1.25>i/64-.12?'0123456789abcdef'[Math.floor(rnd(i+Math.floor(t*24))*16)]:o[i]),X=W*.07+(i%16)*g,Y=H*.48+Math.floor(i/16)*g*1.3,d=on&&n[i]!=o[i];rr(X+2,Y+2,g-4,g*1.3-5,5*S);x.fillStyle=d?'rgba(83,245,176,.2)':'rgba(189,201,213,.07)';x.fill();T(ch,X+g/2,Y+g*.82,d?M:G,17,600,'JetBrains Mono','center')}},
/* a phishing email gives itself away */
cs101c(t){const c=t%11,rows=[['From','help@gmb-secure.example',.15,'Fake domain'],['Subject','URGENT: password expiring',.27,'Pressure'],['','Dear customer,',.42,'No name'],['','Sign in within 2 hours.',.52,'Deadline'],['','https://gmb.login-check.example',.64,'Wrong link']];rr(W*.05,H*.05,W*.9,H*.7,12*S);x.fillStyle=I;x.fill();const y=H*(.05+.7*cl((c-.6)/7)),out=1-ez((c-10)/.8);let n=0;
 rows.forEach((r,i)=>{const Y=H*r[2],hit=ez((y-Y)/(22*S))*out;if(hit>.5)n++;if(hit){x.globalAlpha=hit;x.fillStyle='rgba(137,121,255,.3)';rr(W*.075,Y-20*S,W*.85,30*S,6*S);x.fill();x.globalAlpha=1}let X=W*.1;if(r[0]){T(r[0],X,Y,G,14);X+=Math.max(66*S,50)}T(r[1],X,Y,P,15,i==1?600:400);if(hit){x.globalAlpha=hit;T(r[3],W*.9,Y,P,13.5,600,'Inter','right');x.globalAlpha=1}});
 if(c<7.7&&c>.6){x.fillStyle=M;x.fillRect(W*.05,y,W*.9,2.5*S)}T(n+' warning signs found',W*.05,H*.88,n==5?M:P,20,600);if(n==5){x.globalAlpha=out;T('Report it, do not click',W*.95,H*.88,G,15,400,'Inter','right');x.globalAlpha=1}},
/* the same findings, sorted by score and then by real risk */
cs102b(t){const f=[['Test server',9.8,0,'isolated'],['Office printer',9.1,1,'low value'],['VPN gateway',8.6,2,'being exploited'],['Core database',8.1,3,'critical asset'],['HR file share',7.5,4,'sensitive data']],to=[4,3,0,1,2],rk=[.22,.3,.98,.84,.66],c=t%9,u=ez((c-2.2)/1.5)*(1-ez((c-8)/.9));T(u<.5?'Sorted by CVSS score':'Sorted by risk',W*.06,H*.12,u<.5?P:M,20,600);const h=H*.15;
 f.forEach((r,i)=>{const v=ez(u*1.5-i*.1),Y=H*.2+(i+(to[i]-i)*v)*h,top=to[i]<2&&u>.7,w=(W*.6)*(r[1]/10*(1-v)+rk[i]*v);x.globalAlpha=.96;rr(W*.06,Y,W*.88,h-10*S,7*S);x.fillStyle=I;x.fill();rr(W*.06,Y,w,h-10*S,7*S);x.fillStyle=top?M:v>.5?'rgba(169,156,255,.28)':'rgba(169,156,255,.5)';x.fill();x.globalAlpha=1;const col=top?I:P;T(r[0],W*.09,Y+h*.52,col,16,600);T(u<.5?r[1].toFixed(1):r[3],W*.91,Y+h*.52,P,15,500,'Inter','right')})},
/* four evidence sources fall into one ordered timeline */
cs102c(t){const src=['Mail log','Windows log','Zeek','Cloud audit'],e=[[0,'08:12','link clicked'],[1,'08:14','script started'],[2,'08:15','beacon begins'],[1,'08:47','remote logon'],[2,'09:05','large upload'],[3,'09:09','key created'],[3,'09:21','key disabled']],c=t%10,out=1-ez((c-9.1)/.7),g=W*.225;
 src.forEach((s,i)=>{const X=W*.06+i*g;rr(X,H*.05,g-12*S,H*.1,7*S);x.fillStyle=I;x.fill();T(s,X+(g-12*S)/2,H*.115,P,13.5,600,'Inter','center')});x.strokeStyle=N;x.lineWidth=2*S;x.beginPath();x.moveTo(W*.24,H*.24);x.lineTo(W*.24,H*.97);x.stroke();
 e.forEach((r,i)=>{const u=ez((c-.5-((i*3)%7)*.65)/1),X0=W*.06+r[0]*g+g*.45,X1=W*.24,Y0=H*.15,Y1=H*(.27+i*.108),X=X0+(X1-X0)*u,Y=Y0+(Y1-Y0)*u;if(u<=0)return;x.globalAlpha=out;x.fillStyle=i==6?M:L;x.beginPath();x.arc(X,Y,7*S,0,7);x.fill();if(u>.85){x.globalAlpha=out*cl((u-.85)*7);T(r[1],W*.2,Y1+5*S,G,14,400,'JetBrains Mono','right');T(r[2],W*.29,Y1+5*S,i==6?M:P,16,600);T(src[r[0]],W*.94,Y1+5*S,G,13.5,400,'Inter','right')}x.globalAlpha=1})},
/* one control answers three frameworks */
grc101b(t){const h=['ISO/IEC 27001','NIST CSF 2.0','CIS Controls v8'],r=[['A.8.13 Backup','PR.DS-11','11 Data recovery'],['A.8.15 Logging','PR.PS-04','8 Audit logs'],['A.8.8 Weaknesses','ID.RA-01','7 Weaknesses'],['A.5.19 Suppliers','GV.SC','15 Providers']],ord=[[0,1,2,3],[2,0,3,1],[1,3,0,2]],c=t%12,cw=W*.27,xs=[W*.04,W*.365,W*.69],ch=H*.13,out=1-ez((c-11.1)/.7),Y=(a,i)=>H*.2+ord[a][i]*H*.185,act=Math.floor((c-.6)/2.5);
 h.forEach((s,a)=>T(s,xs[a]+cw/2,H*.11,G,14.5,600,'Inter','center'));
 r.forEach((q,i)=>{const u=cl((c-.6-i*2.5)/1.8);for(let a=0;a<2;a++){const v=ez(u*2-a);if(!v)continue;const X0=xs[a]+cw,X1=xs[a+1],y0=Y(a,i)+ch/2,y1=Y(a+1,i)+ch/2;x.save();x.beginPath();x.rect(X0,0,(X1-X0)*v,H);x.clip();x.globalAlpha=out*(act==i||act>3?1:.45);x.strokeStyle=act==i?M:L;x.lineWidth=(act==i?4:2.5)*S;x.beginPath();x.moveTo(X0,y0);x.bezierCurveTo((X0+X1)/2,y0,(X0+X1)/2,y1,X1,y1);x.stroke();x.restore()}
  q.forEach((s,a)=>{const on=u*2>a-.02&&u>0,y=Y(a,i);rr(xs[a],y,cw,ch,8*S);x.fillStyle=on&&act==i?M:I;x.fill();x.strokeStyle=on?(act==i?M:L):N;x.lineWidth=1.5*S;x.stroke();T(s,xs[a]+cw/2,y+ch*.6,on&&act==i?I:P,13.2,600,'Inter','center')})});T(act>=0&&act<4?'Test one control, answer three frameworks':'Four controls mapped',W*.04,H*.97,act>3?M:G,15,500)},
/* an audit finding builds up, part by part */
grc101c(t){const p=[['Condition','6 of 25 leavers still had active accounts'],['Criteria','Policy: disable access within 24 hours'],['Cause','HR does not notify IT on the last day'],['Effect','Former staff could still open bank data'],['Recommendation','Link the HR system to account removal']],c=t%13,out=1-ez((c-12)/.8),h=H*.172;p.forEach((r,i)=>{const u=cl((c-.4-i*2)/1.7)*out,Y=H*.05+i*h;x.globalAlpha=.35+.65*ez(u*3);rr(W*.05,Y,W*.9,h-10*S,8*S);x.fillStyle=I;x.fill();x.fillStyle=i==4?M:V;const q=ez(u*3);rr(W*.05,Y,W*.9*0+8*S,(h-10*S)*q+.01,3*S);x.fill();T(r[0],W*.1,Y+h*.36,i==4?M:L,15,600);const n=Math.floor(r[1].length*cl(u*1.2));T(r[1].slice(0,n)+(u>0&&u<.84&&Math.floor(t*3)%2?'|':''),W*.1,Y+h*.7,P,15.5);x.globalAlpha=1})},
/* tuning removes noise and keeps every true alert */
de101b(t){const c=t%10,nx=14,ny=8,g=W*.9/nx,tp=[17,38,52,77,93],st=[ez((c-1.5)/.8),ez((c-3.6)/.8),ez((c-5.7)/.8)],back=ez((c-9.1)/.8);let fp=0;for(let i=0;i<nx*ny;i++){const X=W*.05+(i%nx+.5)*g,Y=H*.05+(Math.floor(i/nx)+.5)*g*.98,is=tp.includes(i),q=rnd(i),grp=q<.42?0:q<.72?1:q<.95?2:3;const off=is||grp==3?0:st[grp]*(1-back),s=1-off;if(!is&&s>.5)fp++;x.globalAlpha=Math.max(.06,s);x.fillStyle=is?M:L;x.beginPath();x.arc(X,Y,(is?10+2*Math.sin(t*4+i):7*s+1.5)*S,0,7);x.fill();x.globalAlpha=1}
 const pr=tp.length/(tp.length+fp),Y=H*.75,lab=c<1.5||c>9.1?'Before tuning':c<3.6?'Exclude the backup account':c<5.7?'Require an unusual parent process':'Add a reviewed host list';T(lab,W*.05,Y,P,17,600);[['Precision',pr],['True alerts kept',1]].forEach(([s,v],i)=>{const y=H*(.82+i*.085);T(s,W*.05,y+12*S,G,14.5);rr(W*.32,y,W*.5,14*S,7*S);x.fillStyle=I;x.fill();rr(W*.32,y,Math.max(14*S,W*.5*v),14*S,7*S);x.fillStyle=M;x.fill();T(Math.round(v*100)+'%',W*.95,y+13*S,P,15,600,'Inter','right')})},
/* the detection lifecycle never stops */
de101c(t){const n=['Threat','Requirement','Telemetry','Write','Document','Test','Release','Tune'],cx=W/2,cy=H/2,R1=H*.355,k=(t*.55)%8,a=i=>-Math.PI/2+i*Math.PI/4;x.lineWidth=3*S;x.strokeStyle=N;x.beginPath();x.arc(cx,cy,R1,0,7);x.stroke();for(let j=0;j<26;j++){x.globalAlpha=(1-j/26)*.9;x.strokeStyle=M;x.lineWidth=5*S;x.beginPath();x.arc(cx,cy,R1,a(k-j*.05-.06),a(k-j*.05));x.stroke()}x.globalAlpha=1;
 n.forEach((s,i)=>{const X=cx+R1*Math.cos(a(i)),Y=cy+R1*Math.sin(a(i)),d=((k-i)%8+8)%8,v=d<1.1?1-ez(d/1.1)*.999:0,w=(s.length*9+30)*S;rr(X-w/2,Y-18*S,w,36*S,8*S);x.fillStyle=I;x.fill();x.globalAlpha=v;x.fillStyle=M;x.fill();x.globalAlpha=1;x.strokeStyle=v>.1?M:N;x.lineWidth=1.5*S;x.stroke();T(s,X,Y+5*S,v>.5?I:P,15,600,'Inter','center')});const w=['What could hit us?','What must we catch?','Do we log it?','Express the logic','Explain it to an analyst','Prove it fires','Ship it with a rollback','Cut the noise'][Math.floor(k)];T(w,cx,cy+6*S,P,17,600,'Inter','center')},
/* closing mark: the ESLabs book opens */
mark(t){const u=.5+.5*Math.sin(t*.9),g=H*.05+u*H*.045,b=H*.44,w=H*.27,sl=H*.15,cx=W/2,cy=H*.52,q=(X,Y,w,h,s,c)=>{x.fillStyle=c;x.beginPath();x.moveTo(X,Y);x.lineTo(X+w,Y+s);x.lineTo(X+w,Y+s+h);x.lineTo(X,Y+h);x.closePath();x.fill()};q(cx-g/2-w,cy-b/2-sl/2,w,b,sl,M);q(cx+g/2,cy-b/2+sl*.62,w,b,-sl,V);q(cx+g/2,cy-b/2-H*.02-u*H*.05+sl*.05,w,H*.07,-sl,V)}
});

const stills={cs101:2.2,cs102:9,grc101:11,de101:24,cs101b:7,cs101c:9,cs102b:6,cs102c:8.5,grc101b:10.8,grc101c:11.5,de101b:8,de101c:4,mark:1.7};
let paused=R.matches,last=0,raf=0;
const st=[...D.querySelectorAll('canvas[data-scene]')].map(c=>({c,k:c.dataset.scene,x:c.getContext('2d'),t:c.dataset.scene=='de101'?22:0,on:false}));
const size=o=>{const r=o.c.getBoundingClientRect(),q=Math.min(devicePixelRatio||1,2);o.W=r.width;o.H=r.height;o.c.width=r.width*q;o.c.height=r.height*q;o.x.setTransform(q,0,0,q,0,0)};
const draw=(o,t)=>{W=o.W;H=o.H;S=W/560;x=o.x;x.clearRect(0,0,W,H);scenes[o.k](t)};
const tick=n=>{const d=last?Math.min(.05,(n-last)/1000):0;last=n;let any=false;st.forEach(o=>{if(o.on){any=true;o.t+=d;draw(o,o.t)}});raf=any&&!paused?requestAnimationFrame(tick):0};
const go=()=>{if(!raf&&!paused){last=0;raf=requestAnimationFrame(tick)}};
const pb=D.querySelector('.pause'),lab=()=>{pb.setAttribute('aria-label',paused?'Play animations':'Pause animations');pb.title=pb.getAttribute('aria-label');pb.innerHTML=`<svg width="16" height="16" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="${paused?'M3 1l11 7-11 7z':'M3 1h3.5v14H3zM9.5 1H13v14H9.5z'}"/></svg>`;D.documentElement.classList.toggle('still',paused)};
pb.hidden=false;pb.onclick=()=>{paused=!paused;lab();if(paused){cancelAnimationFrame(raf);raf=0}else go()};lab();
const redraw=()=>st.forEach(o=>{size(o);draw(o,paused&&o.t<1||R.matches?stills[o.k]:o.t)});
addEventListener('resize',redraw);redraw();D.fonts&&D.fonts.ready.then(redraw);
const vo=new IntersectionObserver(es=>{es.forEach(e=>{const o=st.find(q=>q.c==e.target);if(e.isIntersecting&&!o.on&&o.k.length>5&&o.k!='mark')o.t=0;o.on=e.isIntersecting});go()},{rootMargin:'-40px'});st.forEach(o=>vo.observe(o.c));
window.__still=(t,k)=>{paused=true;cancelAnimationFrame(raf);raf=0;const o=st.find(q=>q.k==k)||st[0];draw(o,t)};
/* numbers count up once */
if(!R.matches){const f=D.querySelector('.facts');new IntersectionObserver((e,ob)=>{if(!e[0].isIntersecting)return;ob.disconnect();f.querySelectorAll('dd').forEach(d=>{const v=+d.textContent,s=performance.now();const r=n=>{const u=cl((n-s)/1100);d.textContent=Math.round(v*(1-Math.pow(1-u,3)));if(u<1)requestAnimationFrame(r);else d.textContent=v};requestAnimationFrame(r)})}).observe(f)}
/* list items arrive one after another */
D.querySelectorAll('.in,.out').forEach(g=>g.querySelectorAll('li').forEach((l,i)=>l.style.setProperty('--i',i)));
})();
