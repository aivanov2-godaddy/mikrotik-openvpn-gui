/* Local appearance preferences only. No account data or network requests. */
(() => {
  "use strict";
  const root = document.documentElement;
  const picker = document.querySelector("#portal-theme");
  const motionButton = document.querySelector("#portal-motion");
  const canvas = document.querySelector("#orbit-scene");
  if (!picker || !motionButton || !canvas) return;
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
  const read = (key) => { try { return localStorage.getItem(key); } catch { return null; } };
  const write = (key, value) => { try { localStorage.setItem(key, value); } catch { /* Per-page selection still works. */ } };
  const validTheme = (value) => value === "orbit" ? "orbit" : "default";
  let theme = validTheme(read("vpn-portal-theme"));
  let paused = read("vpn-portal-motion") === "paused";
  let gl = null;
  let program = null;
  let attempted = false;
  let frame = null;
  let previous = 0;
  let elapsed = 0;
  let mouseX = 0, mouseY = 0, targetX = 0, targetY = 0;
  let uniforms = null;
  const vertex = `attribute vec2 position; void main(){gl_Position=vec4(position,0.,1.);}`;
  const fragment = `
    precision mediump float;
    uniform vec2 resolution;
    uniform vec2 pointer;
    uniform float time;
    float glow(float d,float w){return exp(-abs(d)/w);}
    vec3 studio(vec3 r){
      float band=sin(r.y*7.0+r.x*2.7+sin(r.z*3.0+time*.13));
      vec3 c=mix(vec3(.055,.075,.16),vec3(.53,.67,.91),smoothstep(-.4,.8,band));
      c=mix(c,vec3(.44,.24,.68),smoothstep(.1,.9,sin(r.x*4.0-r.z*2.0))*.46);
      c+=vec3(.77,.94,1.)*pow(max(0.,dot(r,normalize(vec3(-.6,.8,1.)))),22.)*1.7;
      c+=vec3(.62,.67,1.)*glow(r.x+r.y*.36-.28,.055)*.55;
      return c;
    }
    void main(){
      vec2 uv=(gl_FragCoord.xy-.5*resolution)/min(resolution.x,resolution.y)*2.;
      vec3 ro=vec3(pointer.x*.13,pointer.y*.1,4.0);
      vec3 rd=normalize(vec3(uv*1.7,-3.));
      float b=dot(ro,rd),disc=b*b-dot(ro,ro)+1.;
      float hit=100.;
      vec3 color=vec3(0.); float alpha=0.;
      if(disc>0.){
        hit=-b-sqrt(disc);
        vec3 p=ro+rd*hit;
        vec3 n=normalize(p);
        float a=time*.13;
        vec3 q=vec3(n.x*cos(a)-n.z*sin(a),n.y,n.x*sin(a)+n.z*cos(a));
        float wave=sin(q.y*13.+sin(q.x*8.+q.z*3.))*sin(q.z*9.+q.x*5.);
        n=normalize(n+vec3(wave*.018,sin(q.z*17.+a)*.015,0.));
        vec3 reflected=reflect(rd,n);
        float rim=pow(1.-max(0.,dot(n,-rd)),3.);
        color=studio(reflected)*(.78+.22*max(0.,n.y));
        color+=vec3(.3,.65,.95)*rim*.8;
        color*=.85+.15*sin(q.y*28.+sin(q.x*9.));
        color=pow(max(color,vec3(0.)),vec3(.8));
        alpha=smoothstep(0.,.012,disc);
      }
      for(int i=0;i<3;i++){
        float fi=float(i);
        vec3 plane=normalize(vec3(.2+fi*.43,.78-fi*.14,.38-fi*.32));
        float t=-dot(ro,plane)/dot(rd,plane);
        vec3 p=ro+t*rd;
        float radius=1.48+fi*.16;
        float distance=length(p)-radius;
        if(t>0. && t<hit){
          float line=glow(distance,.006);
          float halo=glow(distance,.045)*.12;
          float angle=atan(p.z,p.x)+p.y*.6;
          float pulse=pow(max(0.,cos(angle*3.-time*(.32+fi*.12)+fi*2.)),30.);
          vec3 ring=mix(vec3(.4,.68,.94),vec3(.72,.57,1.),fi*.35);
          float strength=(line*1.6+halo)*(0.6+pulse*1.4);
          color+=ring*strength;
          alpha=max(alpha,min(.85,strength));
          float node=glow(distance,.015)*pow(max(0.,cos(angle-time*.22-fi*1.7)),850.);
          color+=vec3(.7,.9,1.)*node*1.5;
          alpha=max(alpha,min(1.,node));
        }
      }
      float atmosphere=glow(length(uv)-.465,.055)*.1;
      if(disc<=0.){color+=vec3(.2,.43,.8)*atmosphere;alpha=max(alpha,atmosphere);}
      gl_FragColor=vec4(color,alpha);
    }`;

  function initialize() {
    if (attempted) return;
    attempted = true;
    try {
      gl = canvas.getContext("webgl", { alpha: true, antialias: false, depth: false, powerPreference: "low-power", premultipliedAlpha: false });
      if (!gl) throw new Error("unavailable");
      const shader = (type, text) => {
        const value = gl.createShader(type);
        gl.shaderSource(value, text); gl.compileShader(value);
        if (!gl.getShaderParameter(value, gl.COMPILE_STATUS)) { gl.deleteShader(value); throw new Error("shader"); }
        return value;
      };
      const vs = shader(gl.VERTEX_SHADER, vertex), fs = shader(gl.FRAGMENT_SHADER, fragment);
      program = gl.createProgram(); gl.attachShader(program, vs); gl.attachShader(program, fs); gl.linkProgram(program);
      gl.deleteShader(vs); gl.deleteShader(fs);
      if (!gl.getProgramParameter(program, gl.LINK_STATUS)) throw new Error("program");
      gl.useProgram(program);
      const buffer = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
      gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1,-1, 1,-1, -1,1, -1,1, 1,-1, 1,1]), gl.STATIC_DRAW);
      const location = gl.getAttribLocation(program, "position"); gl.enableVertexAttribArray(location); gl.vertexAttribPointer(location, 2, gl.FLOAT, false, 0, 0);
      uniforms = { resolution: gl.getUniformLocation(program, "resolution"), time: gl.getUniformLocation(program, "time"), pointer: gl.getUniformLocation(program, "pointer") };
      canvas.parentElement.dataset.renderer = "webgl";
      resize();
    } catch {
      gl = null; program = null;
      canvas.parentElement.dataset.renderer = "fallback";
    }
  }
  function resize() {
    if (!gl || theme !== "orbit") return;
    const box = canvas.getBoundingClientRect();
    if (!box.width || !box.height) return;
    const scale = Math.min(window.devicePixelRatio || 1, 1.25, 720 / box.width, 720 / box.height);
    canvas.width = Math.max(1, Math.round(box.width * scale));
    canvas.height = Math.max(1, Math.round(box.height * scale));
    gl.viewport(0, 0, canvas.width, canvas.height);
    render();
  }
  function render() {
    if (!gl || !program || theme !== "orbit" || document.hidden) return;
    gl.uniform2f(uniforms.resolution, canvas.width, canvas.height);
    gl.uniform1f(uniforms.time, elapsed);
    gl.uniform2f(uniforms.pointer, mouseX, mouseY);
    gl.drawArrays(gl.TRIANGLES, 0, 6);
  }
  function animate(now) {
    frame = null;
    if (theme !== "orbit" || paused || reduced.matches || document.hidden || !gl) return;
    if (now - previous >= 1000 / 30) {
      elapsed += Math.min((now - previous) / 1000, .05);
      previous = now;
      mouseX += (targetX - mouseX) * .06; mouseY += (targetY - mouseY) * .06;
      render();
    }
    frame = requestAnimationFrame(animate);
  }
  function sync() {
    if (frame !== null) cancelAnimationFrame(frame);
    frame = null;
    const stopped = paused || reduced.matches;
    root.dataset.theme = theme;
    root.dataset.motion = stopped ? "paused" : "running";
    picker.value = theme;
    motionButton.hidden = theme !== "orbit";
    motionButton.disabled = reduced.matches;
    motionButton.setAttribute("aria-pressed", String(stopped));
    motionButton.setAttribute("aria-label", reduced.matches ? "Reduced motion follows device settings" : (paused ? "Resume decorative motion" : "Pause decorative motion"));
    motionButton.querySelector("span").textContent = reduced.matches ? "Reduced motion" : (paused ? "Resume motion" : "Pause motion");
    if (theme === "orbit") {
      initialize(); resize(); render();
      if (!stopped && !document.hidden && gl) { previous = performance.now(); frame = requestAnimationFrame(animate); }
    }
  }
  picker.addEventListener("change", () => { theme = validTheme(picker.value); write("vpn-portal-theme", theme); sync(); });
  motionButton.addEventListener("click", () => { paused = !paused; write("vpn-portal-motion", paused ? "paused" : "system"); sync(); });
  reduced.addEventListener("change", sync);
  document.addEventListener("visibilitychange", sync);
  window.addEventListener("pagehide", () => { if (frame !== null) cancelAnimationFrame(frame); frame = null; });
  window.addEventListener("pageshow", sync);
  window.addEventListener("resize", resize, { passive: true });
  window.addEventListener("pointermove", (event) => {
    if (theme !== "orbit" || paused || reduced.matches || event.pointerType === "touch") return;
    targetX = event.clientX / window.innerWidth * 2 - 1; targetY = 1 - event.clientY / window.innerHeight * 2;
  }, { passive: true });
  window.addEventListener("storage", (event) => {
    if (event.key === "vpn-portal-theme") { theme = validTheme(event.newValue); sync(); }
    if (event.key === "vpn-portal-motion") { paused = event.newValue === "paused"; sync(); }
  });
  canvas.addEventListener("webglcontextlost", (event) => { event.preventDefault(); if (frame !== null) cancelAnimationFrame(frame); frame = null; gl = null; program = null; canvas.parentElement.dataset.renderer = "fallback"; });
  canvas.addEventListener("webglcontextrestored", () => { attempted = false; sync(); });
  if (typeof ResizeObserver !== "undefined") new ResizeObserver(resize).observe(canvas);
  sync();
})();
