async function refreshLive(){
  const risk=document.getElementById('riskScore');
  if(!risk) return;
  try{
    const r=await fetch('/api/live');
    if(!r.ok) return;
    const data=await r.json();
    const m=data.metrics;
    risk.textContent=`${m.risk_score}/100`;
    document.getElementById('queuedAlerts').textContent=data.queued_alerts;
    ['cpu','ram','disk'].forEach(k=>{
      document.getElementById(`${k}Val`).textContent=`${m[k]}%`;
      document.getElementById(`${k}Bar`).value=m[k];
    });
    document.getElementById('connVal').textContent=m.active_connections;
    document.getElementById('procVal').textContent=m.process_count;
    const feed=document.getElementById('eventFeed');
    if(feed){feed.innerHTML=data.events.map(e=>`<article class="event ${e.severity}"><strong>${e.title}</strong><span>${e.ts} · ${e.category} · Risk ${e.risk_score}</span><p>${e.detail}</p></article>`).join('') || '<p>No events yet.</p>';}
  }catch(e){console.log(e)}
}
setInterval(refreshLive,5000);
refreshLive();
