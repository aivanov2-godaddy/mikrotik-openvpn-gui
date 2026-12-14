/* Local appearance preferences only. No account data or network requests. */
(() => {
  "use strict";
  const root = document.documentElement;
  const motionButton = document.querySelector("#portal-motion");
  const canvas = document.querySelector("#orbit-scene");
  if (!motionButton || !canvas) return;
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
  const read = (key) => { try { return localStorage.getItem(key); } catch { return null; } };
  const write = (key, value) => { try { localStorage.setItem(key, value); } catch { /* Per-page selection still works. */ } };
  const theme = "orbit";
  let paused = read("vpn-portal-motion") === "paused";
  let gl = null;
  let program = null;
  let attempted = false;
  let frame = null;
  let previous = 0;
  let elapsed = 0;
  let mouseX = 0, mouseY = 0, targetX = 0, targetY = 0;
  let uniforms = null;
  let qualityScale = 1, slowFrames = 0, lastCallback = 0;
  let maxDimension = 4096;
  const vertex = `attribute vec2 position; void main(){gl_Position=vec4(position,0.,1.);}`;
  // Pixel-aware coverage smooths shader geometry; MSAA on a fullscreen quad cannot.
  const fragment = `
    #ifdef GL_FRAGMENT_PRECISION_HIGH
      precision highp float;
    #else
      precision mediump float;
    #endif
    uniform vec2 resolution;
    uniform vec2 pointer;
    uniform float time;
    float footprint(float value){
      #ifdef ORBIT_DERIVATIVES
        return max(length(vec2(dFdx(value),dFdy(value))),.00001);
      #else
        return 5.0/min(resolution.x,resolution.y);
      #endif
    }
    float softbox(vec3 r,vec3 direction,float sharpness){
      return pow(max(0.,dot(r,normalize(direction))),sharpness);
    }
    vec3 studio(vec3 r){
      // Broad, restrained photographic lights instead of rippled neon stripes.
      vec3 c=mix(vec3(.012,.019,.038),vec3(.11,.16,.24),smoothstep(-.4,.7,r.y));
      c+=vec3(.76,.87,1.)*softbox(r,vec3(-.75,1.3,1.),12.)*2.6;
      c+=vec3(.40,.50,.78)*softbox(r,vec3(1.,.35,.8),24.)*.85;
      c+=vec3(.46,.31,.60)*softbox(r,vec3(-.6,-.6,.7),7.)*.32;
      float strip=exp(-pow((r.x+r.y*.22-.5)/.08,2.));
      c+=vec3(.75,.85,1.)*strip*smoothstep(-.65,.45,r.y)*.45;
      return c;
    }
    vec3 displayColor(vec3 c){
      c=(c*(2.51*c+.03))/(c*(2.43*c+.59)+.14);
      return pow(clamp(c,0.,1.),vec3(1./2.2));
    }
    void main(){
      vec2 uv=(gl_FragCoord.xy-.5*resolution)/min(resolution.x,resolution.y)*2.;
      vec3 ro=vec3(pointer.x*.13,pointer.y*.1,4.0);
      vec3 rd=normalize(vec3(uv*1.7,-3.));
      float b=dot(ro,rd),disc=b*b-dot(ro,ro)+1.;
      float edge=footprint(disc)*.6;
      float hit=100.;
      vec3 color=vec3(0.); float alpha=0.;
      if(disc>-edge){
        hit=-b-sqrt(max(0.,disc));
        vec3 n=normalize(ro+rd*hit);
        vec3 reflected=reflect(rd,n);
        // Slow environment rotation retains a geometrically smooth globe.
        float a=sin(time*.06)*.12;
        reflected.xz=mat2(cos(a),-sin(a),sin(a),cos(a))*reflected.xz;
        float facing=max(0.,dot(n,-rd));
        float fresnel=.70+.30*pow(1.-facing,5.);
        vec3 metal=studio(reflected)*fresnel;
        metal+=vec3(.035,.07,.12)*pow(1.-facing,3.);
        alpha=smoothstep(-edge,edge,disc);
        color=metal*alpha;
      }
      for(int i=0;i<3;i++){
        float fi=float(i);
        vec3 plane=normalize(vec3(.2+fi*.43,.78-fi*.14,.38-fi*.32));
        float denom=dot(rd,plane);
        float safeDenom=denom<0.?min(denom,-.001):max(denom,.001);
        float t=-dot(ro,plane)/safeDenom;
        vec3 p=ro+t*rd;
        float distance=length(p)-(1.48+fi*.16);
        float aa=footprint(distance)*.7;
        float line=1.-smoothstep(max(0.,.002-aa),.002+aa,abs(distance));
        float halo=exp(-abs(distance)/.018)*.045;
        if(abs(denom)>.001 && t>0. && t<min(hit,20.)){
          float angle=atan(p.z,p.x)+p.y*.6;
          float pulse=pow(max(0.,cos(angle-time*.15-fi*1.7)),180.);
          vec3 ring=mix(vec3(.25,.55,.77),vec3(.55,.48,.78),fi*.3);
          float coverage=clamp(line*(.45+pulse*.45)+halo,0.,.95);
          color=mix(color,ring*(1.+pulse),coverage);
          alpha=coverage+alpha*(1.-coverage);
        }
      }
      // Correct premultiplication preserves clean translucent silhouettes.
      gl_FragColor=vec4(displayColor(color/max(alpha,.00001))*alpha,alpha);
    }`;

  function initialize() {
    if (attempted) return;
    attempted = true;
    try {
      gl = canvas.getContext("webgl", { alpha: true, antialias: false, depth: false, powerPreference: "low-power", premultipliedAlpha: true });
      if (!gl) throw new Error("unavailable");
      const derivatives = gl.getExtension("OES_standard_derivatives");
      const limits = gl.getParameter(gl.MAX_VIEWPORT_DIMS);
      maxDimension = Math.min(4096, gl.getParameter(gl.MAX_RENDERBUFFER_SIZE), limits[0], limits[1]);
      const shader = (type, text) => {
        const value = gl.createShader(type);
        gl.shaderSource(value, text); gl.compileShader(value);
        if (!gl.getShaderParameter(value, gl.COMPILE_STATUS)) { gl.deleteShader(value); throw new Error("shader"); }
        return value;
      };
      const vs = shader(gl.VERTEX_SHADER, vertex), fs = shader(gl.FRAGMENT_SHADER, (derivatives ? "#extension GL_OES_standard_derivatives : enable\n#define ORBIT_DERIVATIVES\n" : "") + fragment);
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
    const motionScale = paused || reduced.matches ? 1 : qualityScale;
    const scale = motionScale * Math.min(window.devicePixelRatio || 1, 2,
      Math.sqrt(4000000 / (box.width * box.height)), maxDimension / box.width, maxDimension / box.height);
    const width = Math.max(1, Math.floor(box.width * scale));
    const height = Math.max(1, Math.floor(box.height * scale));
    if (canvas.width !== width || canvas.height !== height) { canvas.width = width; canvas.height = height; }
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
    // Reduce only the decorative canvas after sustained missed frame callbacks.
    // DOM typography and SVGs always keep the browser's native resolution.
    slowFrames = lastCallback && now - lastCallback > 50 ? slowFrames + 1 : 0;
    lastCallback = now;
    if (slowFrames >= 12 && qualityScale > .55) {
      qualityScale = Math.max(.55, qualityScale * .8); slowFrames = 0; resize();
    }
    if (now - previous >= 1000 / 30) {
      elapsed = (elapsed + Math.min((now - previous) / 1000, .05)) % 209.439510239;
      previous = now;
      mouseX += (targetX - mouseX) * .06; mouseY += (targetY - mouseY) * .06;
      render();
    }
    frame = requestAnimationFrame(animate);
  }
  function sync() {
    if (frame !== null) cancelAnimationFrame(frame);
    frame = null;
    lastCallback = 0; slowFrames = 0;
    const stopped = paused || reduced.matches;
    root.dataset.theme = theme;
    root.dataset.motion = stopped ? "paused" : "running";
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
    if (event.key === "vpn-portal-motion") { paused = event.newValue === "paused"; sync(); }
  });
  canvas.addEventListener("webglcontextlost", (event) => { event.preventDefault(); if (frame !== null) cancelAnimationFrame(frame); frame = null; gl = null; program = null; canvas.parentElement.dataset.renderer = "fallback"; });
  canvas.addEventListener("webglcontextrestored", () => { attempted = false; sync(); });
  if (typeof ResizeObserver !== "undefined") new ResizeObserver(resize).observe(canvas);
  sync();
})();
