(()=>{
const R=matchMedia('(prefers-reduced-motion: reduce)'),D=document,M='#53f5b0',V='#8979ff',L='#a99cff',P='#f3f6f2',G='#bdc9d5',N='#2c3a4d',I='#081525';
D.documentElement.classList.add('js');
const io=new IntersectionObserver(es=>es.forEach(e=>{if(e.isIntersecting){e.target.classList.add('on');io.unobserve(e.target)}}),{rootMargin:'0px 0px -8% 0px'});
D.querySelectorAll('.rv').forEach(e=>io.observe(e));
const tr=D.querySelector('.track');const ds=[...D.querySelectorAll('.track details')];
const sc=()=>{const r=tr.getBoundingClientRect(),y=innerHeight*.62;tr.style.setProperty('--p',Math.max(0,Math.min(1,(y-r.top)/r.height)));ds.forEach(d=>d.classList.toggle('on',d.getBoundingClientRect().top+30<y))};
addEventListener('scroll',sc,{passive:true});addEventListener('resize',sc);ds.forEach(d=>d.addEventListener('toggle',sc));sc();
const cv=D.querySelector('.stage canvas'),x=cv.getContext('2d');let W,H,S;
const fit=()=>{const r=cv.getBoundingClientRect(),q=Math.min(devicePixelRatio||1,2);W=r.width;H=r.height;cv.width=W*q;cv.height=H*q;x.setTransform(q,0,0,q,0,0);S=W/560};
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
const go=scenes[D.body.dataset.course];const still={cs101:2.2,cs102:9,grc101:11,de101:24}[D.body.dataset.course];let on=true,raf=0,base=0,acc=0;
const draw=t=>{x.clearRect(0,0,W,H);go(t)};
const tick=n=>{if(!base)base=n;draw(acc+(n-base)/1000+(D.body.dataset.course=='de101'?22:0));raf=requestAnimationFrame(tick)};
const run=()=>{cancelAnimationFrame(raf);raf=0;if(base){acc+=(performance.now()-base)/1000;base=0}if(R.matches||!on){draw(R.matches?still:acc+(D.body.dataset.course=='de101'?22:0))}else raf=requestAnimationFrame(tick)};
window.__still=t=>{cancelAnimationFrame(raf);on=false;draw(t)};
addEventListener('resize',()=>{fit();if(!raf)draw(still)});R.addEventListener('change',run);
new IntersectionObserver(e=>{on=e[0].isIntersecting;run()}).observe(cv);
fit();run();D.fonts&&D.fonts.ready.then(()=>{fit();if(!raf)draw(still)});
})();
