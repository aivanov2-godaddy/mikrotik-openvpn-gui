/* A self-contained, indexed-by-layer model of an optical switching assembly. */
(() => {
  "use strict";
  const canvasIds = ["signal-stage", "signal-console-stage"];
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const tau = Math.PI * 2;

  const vertexSource = `
    attribute vec3 position, normal, tint;
    attribute float material, layer;
    uniform vec2 viewport, pointer;
    uniform vec3 modes;
    uniform float time, view, spread, density;
    uniform mediump float dots;
    varying mediump vec3 vNormal, vTint, vPos, vLocal;
    varying mediump float vMaterial;
    mat2 rot(float a) { return mat2(cos(a), sin(a), -sin(a), cos(a)); }
    void main() {
      vec3 p = position, n = normal;
      if (layer < 5.) {
        float twist = .14 * sin(view * .72 + layer * .80) + layer * .12 * spread;
        p.xz = rot(twist) * p.xz; n.xz = rot(twist) * n.xz;
        p.y += layer * (.12 + spread * .32);
        p.y += .035 * sin(time * .57);
      }
      if(layer < 5.) {
        float recede = max(modes.x,modes.y);
        p *= 1.-.77*recede-.22*modes.z;
        p.xy += vec2(.93*modes.x-.78*modes.y,-.92*recede);
      }
      if(layer > 7.5 && layer < 9.5) p *= 1.-modes.x*.16;
      if(layer > 9.5 && layer < 10.5) {
        float arise = smoothstep(.10,.95,modes.x);
        p *= .35+arise*.97;
        p.xz = rot(time*.033)*p.xz;
        p.y += .10*arise*sin(time*.45 + p.x);
        if(modes.x < .13){gl_Position=vec4(3.,3.,3.,1.);return;}
      }
      if (layer > 10.5) {
        p.x *= .75+modes.z*.28;
        p.y *= .55+modes.z*.45;
        if(modes.z < .15){gl_Position=vec4(3.,3.,3.,1.);return;}
      }
      if (layer > 5.5 && layer < 7.5) {
        float open = layer < 6.5 ? modes.y : modes.z;
        if(layer < 6.5){
          p *= .13+.98*open;
          p.z += .45*open;
          if(modes.y<.10){gl_Position=vec4(3.,3.,3.,1.);return;}
        }
        p.xz = rot((1.-open)*.38) * p.xz;
        p *= .86 + open*.14;
      }
      float yaw = -.44 + .105 * sin(time * .17) + pointer.x * .10 + view * .32;
      float pitch = .42 + pointer.y * .055 + .055 * sin(view * .8);
      p.xz = rot(yaw) * p.xz; n.xz = rot(yaw) * n.xz;
      p.yz = rot(pitch) * p.yz; n.yz = rot(pitch) * n.yz;
      // Move the camera in as the relay opens, and through the panel field.
      // The eased mode weights also drive projection during navigation.
      float cameraDistance = 6.95 - .42*spread - .68*modes.x - .78*modes.y;
      float distance = cameraDistance - p.z;
      vec2 fit = vec2(min(1., viewport.y / viewport.x), min(1., viewport.x / viewport.y));
      gl_Position = vec4(p.xy * fit * 3.02, (distance - .35) * 1.035 - .35, distance);
      gl_PointSize = dots > 1.5 ? clamp(min(viewport.x,viewport.y)*material/distance, 3., 90.) :
          clamp((material + 1.5) * density * 7. / distance, 1.15, 5.5 * density);
      if(dots>1.5) gl_Position.z -= .003;
      vMaterial = material; vTint = tint;
      if(layer > 8.5 && layer < 9.5) vTint *= .66 + modes.x * 1.1;
      if(layer > 9.5 && layer < 10.5) vTint *= smoothstep(.13,.96,modes.x)*1.25;
      if(layer > 10.5) vTint *= smoothstep(.1,.92,modes.z);
      if(layer > 5.5 && layer < 6.5) vTint *= .43 + modes.y * 1.35;
      if(layer > 6.5 && layer < 7.5) vTint *= .4 + modes.z * 1.2; vNormal = n; vPos = p; vLocal = position;
    }`;
  const fragmentSource = `
    precision mediump float;
    varying mediump vec3 vNormal, vTint, vPos, vLocal;
    varying mediump float vMaterial;
    uniform mediump float dots;
    void main() {
      if (dots > .5) {
        float d = length(gl_PointCoord - .5) * 2.;
        if (d >= 1.) discard;
        float alpha = dots > 1.5 ? .105 * exp(-4.3*d*d) * (1.-d*d) : (1.-d*d)*.94;
        gl_FragColor = vec4(vTint, alpha); return;
      }
      if (vMaterial > .95) { gl_FragColor = vec4(vTint, 1.); return; }
      vec3 n = normalize(vNormal), eye = normalize(vec3(0.,0.,6.8)-vPos);
      vec3 r = reflect(-eye, n);
      float rim = pow(1.-abs(dot(eye,n)), 2.5);
      float band = smoothstep(.44,.62,r.y) * (1.-smoothstep(.76,.97,r.y));
      float side = pow(max(dot(n,normalize(vec3(-.6,.72,.48))),0.),4.);
      float stripe = smoothstep(.73,.97,dot(r,normalize(vec3(.82,.15,.55))));
      // Analytic reflections from a nearby studio strip, so a single milled
      // face carries a continuous tonal sweep as the observer moves.
      vec3 sampleAt = vPos+r*2.7;
      float strip = exp(-2.2*abs(sampleAt.x+.47*sampleAt.z+.42));
      float key = exp(-1.3*abs(sampleAt.z-.31*sampleAt.x-2.2));
      float edge = exp(-2.8*abs(sampleAt.x+2.1));
      float edgeLight = exp(-3.2*abs(sampleAt.x-1.6));
      float grain = fract(sin(dot(floor(vLocal.xz*190.),vec2(13.71,7.53)))*353.3);
      float ao = clamp(.48+.19*vLocal.y+.22*length(vLocal.xz),.38,.93);
      vec3 metal = vTint*(.62+side*.48+grain*.07)*ao;
      metal += band*(vec3(.08,.10,.13)+strip*vec3(.56,.63,.69)+key*vec3(.12,.15,.18));
      metal += vec3(.30,.14,.41)*stripe + vec3(.08,.26,.39)*edge + vec3(.28,.11,.08)*edgeLight;
      gl_FragColor = vec4(metal + rim*vec3(.11,.18,.24),1.);
    }`;
  const skyVertex = `
    attribute vec2 position;
    varying vec2 uv;
    void main() {uv = position; gl_Position = vec4(position,0.,1.);}
  `;
  const skyFragment = `
    precision mediump float;
    varying vec2 uv;
    void main() {
      float wash = exp(-2.2*dot(uv-vec2(-.45,.42),uv-vec2(-.45,.42)));
      float gleam = exp(-4.4*dot(uv-vec2(.34,-.03),uv-vec2(.34,-.03)));
      gl_FragColor = vec4(vec3(.014,.019,.045)+vec3(.016,.09,.15)*wash+vec3(.076,.03,.105)*gleam,1.);
    }`;

  const alloy = [.105,.15,.195], graphite = [.045,.066,.094], titanium = [.31,.36,.42];
  const cyan = [.23,.90,1.], violet = [.68,.50,1.], amber = [1.,.69,.34], white = [.81,.98,1.];
  const sub = (a,b) => a.map((v,i)=>v-b[i]);
  const mix = (a,b,t) => a.map((v,i)=>v+(b[i]-v)*t);
  const cross = (a,b) => [a[1]*b[2]-a[2]*b[1],a[2]*b[0]-a[0]*b[2],a[0]*b[1]-a[1]*b[0]];
  const unit = a => { const length = Math.hypot(...a) || 1; return a.map(v=>v/length); };
  let geometry;
  function makeGeometry() {
    const faces = [], lines = [], points = [], glow = [];
    function vertex(dst,p,n,col,mat,layer) { dst.push(...p,...n,...col,mat,layer); }
    function triangle(a,b,c,col,mat,layer) {
      const n = unit(cross(sub(b,a),sub(c,a)));
      for (const p of [a,b,c]) vertex(faces,p,n,col,mat,layer);
    }
    function quad(a,b,c,d,col,mat,layer) {
      triangle(a,b,c,col,mat,layer); triangle(a,c,d,col,mat,layer);
    }
    function line(a,b,col,layer) {
      for (const p of [a,b]) vertex(lines,p,[0,1,0],col,1,layer);
    }
    function contour(r,y) {
      const corners = Array.from({length:3},(_,i) => [r*Math.cos(tau*i/3+.21), y, r*Math.sin(tau*i/3+.21)]);
      return corners.flatMap((p,i) => [mix(p,corners[(i+2)%3],.109),mix(p,corners[(i+1)%3],.109)]);
    }
    function join(r1,y1,r2,y2,col,mat,layer) {
      const a=contour(r1,y1), b=contour(r2,y2);
      for(let j=0;j<a.length;j++) {const k=(j+1)%a.length;quad(a[j],b[j],b[k],a[k],col,mat,layer);}
    }
    function casting({r,y,h,wall,layer,metal,light}) {
      const edge=.036, bottom=y-h/2, top=y+h/2;
      join(r-edge,bottom,r,bottom+edge,graphite,0,layer);
      join(r,bottom+edge,r,top-edge,metal,0,layer);
      join(r,top-edge,r-edge,top,titanium,0,layer);
      join(r-edge,top,r-wall,top,metal,0,layer);
      join(r-wall,top,r-wall-.012,bottom+.012,graphite,0,layer);
      join(r-wall-.012,bottom+.012,r-edge,bottom,graphite,0,layer);
      // Parallel light pipes let the silhouette read even against the backlight.
      join(r+.003,y+.007,r+.003,y+.024,light,1,layer);
      join(r-.09,top+.001,r-.101,top+.001,light,1,layer);
      const path=contour(r+.007,y);
      const topRail=contour(r-.13,top+.004),innerRail=contour(r-wall+.083,top+.005);
      for(let edgeNo=0;edgeNo<6;edgeNo++){
        const next=(edgeNo+1)%6, p=topRail[edgeNo],q=topRail[next],ii=innerRail[edgeNo],jj=innerRail[next];
        line(p,q,[.31,.37,.45],layer);
        line(ii,jj,graphite,layer);
        for(let i=0;i<25;i++){
          const v=mix(path[edgeNo],path[next],i/25);v[1]+=.019;
          if(edgeNo%2 || i%4===0)vertex(glow,v,[0,1,0],light,.33,layer);
        }
        if(edgeNo%2===0)continue;
        // Two recessed inlays and a succession of connector pads.
        for(const t of [.22,.66]){
          const a=mix(p,q,t),b=mix(p,q,t+.13),c=mix(ii,jj,t+.13),d=mix(ii,jj,t);
          quad(a,b,c,d,graphite,0,layer);
          for(let j=0;j<5;j++){
            const start=mix(a,b,.12+j*.16),end=mix(d,c,.12+j*.16);
            line(mix(start,end,.18),mix(start,end,.83),[.44,.55,.63],layer);
          }
        }
        for(const t of [.09,.52,.9]) {
          const pin=mix(mix(p,q,t),mix(ii,jj,t),.6);
          for(let j=0;j<6;j++){
            const v=a=>[pin[0]+.018*Math.cos(a),top+.008,pin[2]+.018*Math.sin(a)];
            triangle(v(tau*j/6),[pin[0],top+.013,pin[2]],v(tau*(j+1)/6),titanium,0,layer);
          }
        }
      }
      for(const j of [1,3,5]) {
        const a=path[j], b=path[(j+1)%6], lift=(p,d)=>[p[0],p[1]+d,p[2]];
        for(let i=0;i<20;i++) {
          const s=.11+i*.040, left=mix(a,b,s),right=mix(a,b,s+.014);
          quad(lift(left,-.047),lift(left,-.016),lift(right,-.016),lift(right,-.047),i%5===0?white:titanium,i%5===0?1:0,layer);
        }
        // Three milled plates interrupt each long edge of the anodised shell.
        for(const pos of [.10,.48,.84]) {
          const p=mix(a,b,pos), q=mix(a,b,pos+.063);
          quad(lift(p,-.054),lift(p,.043),lift(q,.043),lift(q,-.054),graphite,0,layer);
        }
      }
    }
    const decks=[
      {r:1.55,y:-.88,h:.16,wall:.58,layer:-1.55,metal:graphite,light:violet},
      {r:1.82,y:-.51,h:.18,wall:.43,layer:-.85,metal:alloy,light:cyan},
      {r:1.95,y:-.06,h:.22,wall:.52,layer:0,metal:alloy,light:white},
      {r:1.65,y:.39,h:.18,wall:.43,layer:.8,metal:graphite,light:violet},
      {r:1.22,y:.76,h:.15,wall:.49,layer:1.42,metal:alloy,light:amber},
    ];
    decks.forEach(casting);
    // A faceted optical prism passes through the hollow central channel.
    for(let i=0;i<8;i++){
      const a=tau*i/8,b=tau*(i+1)/8;
      const p=[.37*Math.cos(a),.04,.37*Math.sin(a)],q=[.37*Math.cos(b),.04,.37*Math.sin(b)];
      const color=mix(cyan,violet,(Math.cos(a)+1)*.5);
      triangle([0,.66,0],p,q,color.map(v=>v*.77),0,0);
      triangle([0,-.62,0],q,p,color.map(v=>v*.39),0,0);
      line([0,.66,0],p,white,0);
    }
    // Separate telemetry panes unfold at the edge of the assembly.
    const monitors=[
      [-.93,-.42,.28,1.58,1.04],[-1.88,.18,-.34,.83,.68],[.79,.16,-.18,.98,.69],
      [.73,-.80,.08,.77,.52],[-1.56,-.92,-.13,.91,.49]
    ];
    monitors.forEach(([x,y,z,w,h],k)=>{
      const on=(u,v,offset=0)=>[x+w*u,y+h*v,z+.17*u+offset];
      const a=on(0,0),b=on(1,0),c=on(1,1),d=on(0,1);
      const ink=k%2?violet:cyan;
      quad(a,b,c,d,[.028,.072,.10],0,6);
      for(const [p,q] of [[a,b],[b,c],[c,d],[d,a]])line(p,q,ink,6);
      quad(on(0,.92,.004),on(1,.92,.004),on(1,1,.004),on(0,1,.004),[.04,.13,.19],1,6);
      line(on(.05,.81,.006),on(.38,.81,.006),white,6);
      for(let j=1;j<5;j++)line(on(.06,j*.13+.08,.005),on(.94,j*.13+.08,.005),[.08,.22,.29],6);
      for(let j=0;j<32;j++) {
        const u=.07+j*.027, f=t=>.38+.10*Math.sin(t*.34+k)+.16*Math.sin(t*.91+.5*k);
        if(k%2===0)line(on(u,f(j),.012),on(u+.027,f(j+1),.012),ink,6);
        else line(on(u,.15,.01),on(u,.16+Math.abs(f(j)),.01),j>20?violet:cyan,6);
      }
    });
    for(let j=0;j<7;j++){
      const hues=[[.27,.61,1.],cyan,[.48,1.,.75],[.89,.94,.46],amber,[1.,.44,.58],violet];
      for(let i=0;i<42;i++){
        const at=t=>{const a=.08+t*.033,r=1.88+j*.024;return [Math.cos(a)*r,-.27+j*.028+.19*Math.sin(a),Math.sin(a)*r];};
        line(at(i),at(i+1),hues[j],7);
      }
    }
    let seed=10543;
    function random(){ seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed/4294967296; }
    // A fixed network shell and two incomplete calibrated tracks give depth
    // cues without blinking or sliding the UI.
    const stars=[];
    for(let i=0;i<460;i++) {
      const a=random()*tau, z=random()*2-1, r=3+random()*3.8, m=r*Math.sqrt(1-z*z);
      const p=[m*Math.cos(a),r*z,m*Math.sin(a)];
      if(p[2]>2 && Math.hypot(p[0],p[1])<2)continue;
      const col=mix([.18,.38,.55],[.66,.78,1.],random());
      stars.push(p); vertex(points,p,[0,1,0],col,random()*2.2,9);
    }
    for(let i=0;i<stars.length;i++) {
      for(let j=i+1;j<stars.length;j++) {
        if(Math.hypot(...sub(stars[i],stars[j]))<.88) line(stars[i],stars[j],[.066,.15,.22],9);
      }
    }
    // A dense, dimensional packet mesh becomes the focal object in network views.
    const network=[];
    for(let i=0;i<225;i++) {
      const t=i*.61803398875*tau, v=1-2*(i+.5)/225, r=Math.sqrt(1-v*v);
      const bulge=1.35+.24*Math.cos(3*t)*r+.20*Math.sin(5*v);
      const p=[Math.cos(t)*r*bulge*1.3,v*bulge,Math.sin(t)*r*bulge];
      network.push(p);
      const col=mix([.2,.53,.94],[.68,.98,1.],random());
      vertex(points,p,[0,1,0],col,1.8+random()*2.6,10);
      if(i%3===0)vertex(glow,p,[0,1,0],cyan,.12,10);
    }
    for(let i=0;i<network.length;i++)for(let j=i+1;j<network.length;j++){
      const d=Math.hypot(...sub(network[i],network[j]));
      if(d<.40)line(network[i],network[j],mix([.13,.23,.55],[.13,.70,.85],1-d/.40),10);
    }
    // A white input splits into curved spectral ribbons as the core opens.
    const wavelengths=[[.35,.27,1.],[.22,.53,1.],cyan,[.36,1.,.52],[.98,.93,.31],amber,[1.,.30,.42]];
    for(let hue=0;hue<7;hue++)for(let filament=0;filament<4;filament++){
      const beam=t=>[t*3.35,.08+.18*Math.sin(t*2.8)+(hue-3)*.28*t*t+filament*.012,.26+.36*Math.sin(t*2.6)+(hue-3)*.11*t];
      for(let j=0;j<42;j++){
        const a=beam(j/42),b=beam((j+1)/42);
        line(a,b,wavelengths[hue],11);
        if(j%4===0)vertex(glow,a,[0,1,0],wavelengths[hue],.20,11);
      }
    }
    for(let j=0;j<7;j++)line([-3.8,.22+j*.014,-.31],[0,.08+j*.008,.26],white,11);
    const halo=(a,r,y)=>[Math.cos(a)*r,y+.12*Math.sin(a+.75),Math.sin(a)*r];
    for(let ring=0;ring<2;ring++) for(let i=0;i<182;i++) {
      if(i%71>60 || (ring===1 && i%4===0))continue;
      const r=2.14+ring*.18,y=-.74+ring*.15;
      line(halo(i*tau/182,r,y),halo((i+1)*tau/182,r,y),ring?[.17,.23,.38]:[.16,.47,.59],8);
      if(!ring && i%6===0)line(halo(i*tau/182,r,y),halo(i*tau/182,r+.056,y),cyan,8);
    }
    return [faces,lines,points,glow].map(data=>new Float32Array(data));
  }
  function program(gl, vs, fs) {
    const made = [];
    let linked;
    try {
      for (const [type, source] of [[gl.VERTEX_SHADER,vs],[gl.FRAGMENT_SHADER,fs]]) {
        const shader=gl.createShader(type);
        made.push(shader); gl.shaderSource(shader,source); gl.compileShader(shader);
        if (!gl.getShaderParameter(shader,gl.COMPILE_STATUS)) throw Error("Shader unavailable");
      }
      linked=gl.createProgram();
      made.forEach(shader=>gl.attachShader(linked,shader));
      gl.linkProgram(linked);
      if (!gl.getProgramParameter(linked,gl.LINK_STATUS)) throw Error("Program unavailable");
      return linked;
    } catch (error) {
      if(linked) gl.deleteProgram(linked);
      throw error;
    } finally { made.forEach(shader=>gl.deleteShader(shader)); }
  }
  function renderer(canvas) {
    const gl = canvas.getContext("webgl",{alpha:false, antialias:true, stencil:false, powerPreference:"low-power"});
    if(!gl || gl.isContextLost()) return null;
    const programs=[],buffers=[];
    const dispose=()=>{ for(const p of programs)gl.deleteProgram(p);for(const b of buffers)gl.deleteBuffer(b); };
    function upload(data) {
      const buf=gl.createBuffer();buffers.push(buf);gl.bindBuffer(gl.ARRAY_BUFFER,buf);
      gl.bufferData(gl.ARRAY_BUFFER,data,gl.STATIC_DRAW);return buf;
    }
    try {
      const sky=program(gl,skyVertex,skyFragment);programs.push(sky);
      const object=program(gl,vertexSource,fragmentSource);programs.push(object);
      const bgPosition=gl.getAttribLocation(sky,"position");
      const bg=upload(new Float32Array([-1,-1,3,-1,-1,3]));
      const fields=["position","normal","tint","material","layer"].map(name=>gl.getAttribLocation(object,name));
      const uniforms=Object.fromEntries(["viewport","pointer","time","view","spread","dots","density","modes"].map(k=>[k,gl.getUniformLocation(object,k)]));
      geometry ||= makeGeometry();
      const mesh=geometry.map(upload);
      return {
        dispose,
        draw(state,w,h,dpr){
          const W=Math.max(1,Math.round(w*dpr)),H=Math.max(1,Math.round(h*dpr));
          if(canvas.width!==W||canvas.height!==H){canvas.width=W;canvas.height=H;}
          gl.viewport(0,0,W,H);
          gl.clearDepth(1);gl.clear(gl.DEPTH_BUFFER_BIT);
          gl.disable(gl.DEPTH_TEST);gl.disable(gl.BLEND);
          gl.useProgram(sky);gl.bindBuffer(gl.ARRAY_BUFFER,bg);
          gl.enableVertexAttribArray(bgPosition); gl.vertexAttribPointer(bgPosition,2,gl.FLOAT,false,0,0);
          gl.drawArrays(gl.TRIANGLES,0,3);gl.disableVertexAttribArray(bgPosition);
          gl.useProgram(object);gl.enable(gl.DEPTH_TEST);gl.depthFunc(gl.LEQUAL);
          gl.uniform2f(uniforms.viewport,W,H);
          gl.uniform2f(uniforms.pointer,state.x,state.y);
          gl.uniform1f(uniforms.time,state.clock);
          gl.uniform1f(uniforms.view,state.view);
          gl.uniform1f(uniforms.spread,state.spread);
          gl.uniform3f(uniforms.modes,...state.modes);
          gl.uniform1f(uniforms.density,dpr);
          for(let j=0;j<mesh.length;j++) {
            gl.bindBuffer(gl.ARRAY_BUFFER,mesh[j]);
            let offset=0;
            for(let k=0;k<fields.length;k++){
              const loc=fields[k],size=k<3?3:1;
              gl.enableVertexAttribArray(loc);gl.vertexAttribPointer(loc,size,gl.FLOAT,false,44,offset*4);offset+=size;
            }
            gl.uniform1f(uniforms.dots,Math.max(0,j-1));
            // Etchings and optical beams contribute light; dim traces never
            // paint a black stripe while their stage fades away.
            if(j>=1){gl.enable(gl.BLEND);gl.blendFunc(gl.SRC_ALPHA,gl.ONE);gl.depthMask(false);}
            gl.drawArrays([gl.TRIANGLES,gl.LINES,gl.POINTS,gl.POINTS][j],0,geometry[j].length/11);
          }
          gl.depthMask(true);gl.disable(gl.BLEND);
          for(const loc of fields)gl.disableVertexAttribArray(loc);
          if(!gl.isContextLost())canvas.dataset.renderer="webgl";
        }
      };
    } catch {dispose();return null;}
  }

  const canvases=canvasIds.map(id=>document.getElementById(id)).filter(Boolean);
  if(!canvases.length) return;
  const stages=canvases.map(canvas=>({canvas,engine:null,intersects:false,failed:false,w:0,h:0}));
  const state={clock:0,x:0,y:0,view:0,spread:.24,modes:[.1,0,.3]};
  let px=0,py=0,raf=0,last=0;
  const wanted=()=>document.documentElement.dataset.style==="signal"&&!reduced.matches;
  const active=s=>wanted()&&!document.hidden&&s.intersects&&s.w>0&&s.h>0&&!s.failed;
  const phaseNames = ["assembly", "unfold", "mesh", "panels", "spectrum", "return"];
  const sequence=[
    [0,.03,[.02,.02,.08]], [.95,.98,[.12,.08,.22]], [1.8,.26,[1,.04,.08]],
    [1.0,.38,[.04,1,.10]], [-.18,.58,[.03,.08,1]], [.36,.10,[.07,.04,.22]]
  ];
  const target = () => {
    const screen=document.body.dataset.signalView || "login";
    if(screen==="login") {
      const scroll=Math.min(1,Math.max(0,window.scrollY/Math.max(300,innerHeight*.8)));
      const phase=(state.clock/5.1+scroll*2.8)%sequence.length;
      const i=Math.floor(phase),a=sequence[i],b=sequence[(i+1)%sequence.length];
      let f=Math.max(0,Math.min(1,(phase-i-.38)/.62));
      f=f*f*(3-2*f);
      const phaseName = phaseNames[(i + (f >= .5 ? 1 : 0)) % sequence.length];
      if (document.body.dataset.signalPhase !== phaseName) document.body.dataset.signalPhase = phaseName;
      return [a[0]+(b[0]-a[0])*f,a[1]+(b[1]-a[1])*f,mix(a[2],b[2],f)];
    }
    if(["users","groups","connections"].includes(screen))return [1.8,.29,[1,.12,.14]];
    if(["history","stats","api","notifications"].includes(screen))return [2.8,.45,[.28,1,.28]];
    if(["health","policies","security","administrators"].includes(screen))return [1.2,.96,[.55,.13,.26]];
    if(screen==="themes")return [-1.4,.48,[.27,.28,1]];
    return [.12,screen==="client"?.03:.24,[.23,.12,.36]];
  };
  function animate(now){
    raf=0;
    if(!stages.some(active)){last=0;return;}
    if(last && now-last<1000/30-1){raf=requestAnimationFrame(animate);return;}
    const dt=last?(now-last)/1000:1/30;
    last=now;state.clock+=dt;
    const k=1-Math.exp(-dt*3);
    const [view,spread,modes]=target();
    state.x+=(px-state.x)*k;state.y+=(py-state.y)*k;state.view+=(view-state.view)*k;state.spread+=(spread-state.spread)*k;
    state.modes=modes.map((v,i)=>state.modes[i]+(v-state.modes[i])*k);
    for(const s of stages.filter(active)){
      s.engine ||= renderer(s.canvas);
      if(!s.engine){s.failed=true;continue;}
      const dpr=Math.min(devicePixelRatio||1,2.4,3840/Math.max(s.w,s.h),Math.sqrt(6500000/(s.w*s.h)));
      s.engine.draw(state,s.w,s.h,dpr);
    }
    if(stages.some(active))raf=requestAnimationFrame(animate);
  }
  function sync(){
    if (!wanted() || document.body.dataset.signalView !== "login") delete document.body.dataset.signalPhase;
    if(!wanted()){
      for(const s of stages) {
        delete s.canvas.dataset.renderer;
        if(s.engine){s.engine.dispose();s.engine=null;}
      }
    }
    if(stages.some(active)){if(!raf)raf=requestAnimationFrame(animate);}
    else if(raf){cancelAnimationFrame(raf);raf=0;last=0;}
  }
  const visible=new IntersectionObserver(entries=>{
    for(const entry of entries)stages.find(s=>s.canvas===entry.target).intersects=entry.isIntersecting;
    sync();
  });
  const sized=new ResizeObserver(entries=>{
    for(const entry of entries){
      const s=stages.find(s=>s.canvas===entry.target);s.w=entry.contentRect.width;s.h=entry.contentRect.height;
    }
    sync();
  });
  for(const s of stages) {
    visible.observe(s.canvas);sized.observe(s.canvas);
    s.canvas.addEventListener("webglcontextlost",event=>{
      event.preventDefault();delete s.canvas.dataset.renderer;s.failed=true;s.engine=null;sync();
    });
    s.canvas.addEventListener("webglcontextrestored",()=>{s.failed=false;sync();});
  }
  document.addEventListener("pointermove",e=>{
    if(!wanted() || e.pointerType==="touch")return;
    px=Math.max(-1,Math.min(1,2*e.clientX/innerWidth-1));py=Math.max(-1,Math.min(1,2*e.clientY/innerHeight-1));
  },{passive:true});
  document.addEventListener("visibilitychange",sync);
  document.addEventListener("portal-theme-change",sync);
  document.addEventListener("signal-view-change",sync);
  reduced.addEventListener("change",sync);
  sync();
})();
