import https from 'node:https';
import fs from 'node:fs';
const routes = new Set(['register','heartbeat','metrics','events']);
https.createServer({key:fs.readFileSync('key.pem'),cert:fs.readFileSync('server.pem')},(req,res)=>{
 const route=req.url.split('/').pop();
 if(req.method!=='POST'||!routes.has(route)||req.url!='/api/v1/agents/'+route||req.headers.authorization!=='Bearer fixture'){
 res.writeHead(403).end();return;}
 let body='';
 req.on('data',x=>{body+=x;if(body.length>8000000)req.destroy()});
 req.on('end',()=>{try{
 const p=JSON.parse(body);
 if(!p.agent_id||p.version!==1||!p.batch_id)throw Error();
 console.log(route,p.batch_id);
 res.end('{"ack":true}');
 }catch{res.writeHead(400).end()}});
}).listen(18443,'127.0.0.1');
