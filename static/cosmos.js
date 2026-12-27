// The dashboard artwork is also the fallback when motion or WebGL is unavailable.
(() => {
  const heading = document.querySelector(".orbit-console-heading");
  const motion = matchMedia("(prefers-reduced-motion: reduce)");
  const canvas = document.createElement("canvas");
  canvas.setAttribute("aria-hidden", "true");
  canvas.className = "cosmos-orbit";

  const vertex = `
    attribute vec2 position;
    varying vec2 uv;
    void main() {
      uv = vec2(position.x, -position.y) * 0.5 + 0.5;
      gl_Position = vec4(position, 0., 1.);
    }`;

  const fragment = `
    precision highp float;
    varying vec2 uv;
    uniform sampler2D artwork;
    uniform sampler2D grain;
    uniform float phase;

    // Seamless, stretched turbulence in longitude and latitude.
    float bands(vec2 p) {
      float storm = texture2D(grain, p).r - .5;
      p.y += storm * .052;
      return .52 * texture2D(grain, p * vec2(1., 2.)).r
           + .32 * texture2D(grain, p * vec2(2., 5.)).r
           + .16 * texture2D(grain, p * vec2(4., 11.)).r;
    }

    void main() {
      // The WebP is 1400 x 700. Resolve everything in its tilted equatorial frame.
      vec2 size = vec2(1400., 700.);
      vec2 center = vec2(908., 358.);
      vec2 offset = uv * size - center;
      float tilt = .036 * sin(phase * 12.56637);
      float c = cos(tilt), s = sin(tilt);
      offset = mat2(c, s, -s, c) * offset;
      vec3 color = texture2D(artwork, (center + offset) / size).rgb;
      vec2 p = mat2(.946, .325, -.325, .946) * offset / 333.;
      float r = length(p);
      vec2 orbit = vec2(p.x, p.y / .055);
      float distanceToAxis = length(orbit);
      float ring = smoothstep(1.32, 1.65, distanceToAxis)
                 * (1. - smoothstep(2.85, 3.65, distanceToAxis));
      if (p.y < 0.) ring *= smoothstep(.99, 1.01, r);

      // Rotate the gas underneath a stationary crescent of sunlight.
      if (r < 1.) {
        float z = sqrt(max(0., 1. - r*r));
        float latitude = p.y + .055 * z;
        float longitude = atan(p.x, z) / 6.2831853 - phase;
        float cloud = bands(vec2(longitude, latitude * .24));
        float light = pow(clamp(.52 - .54*p.x - .42*p.y, 0., 1.), 2.);
        float density = smoothstep(.23, .79, cloud) * (.66 + .34*cos(22.*latitude));
        float strength = light * smoothstep(.0, .38, z) * (1. - .9*ring);
        color += strength * (density - .21) * vec3(.23, .16, .33);
      }

      // Sunlit dust follows the same spin, behind the far limb and across the near one.
      if (ring > 0.) {
        float angle = atan(orbit.y, orbit.x) / 6.2831853 + phase;
        float stream = texture2D(grain, vec2(angle, distanceToAxis * .18)).r;
        float sheen = .5 + .5*cos(6.2831853 * (angle * 3. + .11*distanceToAxis));
        float dust = smoothstep(.69, .93, stream);
        color *= 1. + ring * (.60*sheen + .32*dust - .32);
        color += vec3(.08, .05, .12) * ring * dust * sheen;
      }
      gl_FragColor = vec4(color, 1.);
    }`;

  function createRenderer(gl, image) {
    const program = gl.createProgram();
    for (const [type, source] of [[gl.VERTEX_SHADER, vertex], [gl.FRAGMENT_SHADER, fragment]]) {
      const shader = gl.createShader(type);
      gl.shaderSource(shader, source);
      gl.compileShader(shader);
      gl.attachShader(program, shader);
      gl.deleteShader(shader);
    }
    gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
      gl.deleteProgram(program);
      return null;
    }
    gl.useProgram(program);
    const buffer = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
    const position = gl.getAttribLocation(program, "position");
    gl.enableVertexAttribArray(position);
    gl.vertexAttribPointer(position, 2, gl.FLOAT, false, 0, 0);
    const phase = gl.getUniformLocation(program, "phase");

    const textures = ["artwork", "grain"].map((name, unit) => {
      const texture = gl.createTexture();
      gl.activeTexture(gl.TEXTURE0 + unit);
      gl.bindTexture(gl.TEXTURE_2D, texture);
      const wrap = unit === 0 ? gl.CLAMP_TO_EDGE : gl.REPEAT;
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, wrap);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, wrap);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
      gl.uniform1i(gl.getUniformLocation(program, name), unit);
      return texture;
    });
    gl.activeTexture(gl.TEXTURE0);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, image);
    gl.activeTexture(gl.TEXTURE1);
    const noise = Uint8Array.from({ length: 64 * 64 }, () => Math.random() * 256);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.LUMINANCE, 64, 64, 0, gl.LUMINANCE, gl.UNSIGNED_BYTE, noise);
    canvas.width = image.naturalWidth;
    canvas.height = image.naturalHeight;
    gl.viewport(0, 0, canvas.width, canvas.height);
    return {
      draw(seconds) {
        gl.uniform1f(phase, (seconds % 48) / 48);
        gl.drawArrays(gl.TRIANGLES, 0, 3);
      },
      dispose() {
        textures.forEach(texture => gl.deleteTexture(texture));
        gl.deleteBuffer(buffer);
        gl.deleteProgram(program);
      },
    };
  }

  let visible = false;
  let frame = 0;
  let last = 0;
  let elapsed = 0;
  let renderer;
  let failed = false;
  const image = new Image();

  function animate(now) {
    if (now - last >= 1000 / 24) {
      if (last) elapsed += (now - last) / 1000;
      last = now;
      renderer.draw(elapsed);
      if (!canvas.isConnected) heading.append(canvas);
    }
    frame = requestAnimationFrame(animate);
  }

  function sync() {
    const enabled = document.documentElement.dataset.style === "cosmos"
      && document.body.classList.contains("owner-mode") && !motion.matches;
    if (!enabled || !visible || document.hidden || failed) {
      cancelAnimationFrame(frame);
      frame = last = 0;
      if (!enabled || failed) {
        canvas.remove();
        renderer?.dispose();
        renderer = null;
      }
      return;
    }
    if (!image.src) image.src = "/theme-art/cosmos.webp";
    if (!image.naturalWidth || frame) return;
    if (!renderer) {
      const gl = canvas.getContext("webgl", { alpha: false, depth: false, powerPreference: "low-power" });
      renderer = gl && createRenderer(gl, image);
      if (!renderer) {
        failed = true;
        return;
      }
    }
    frame = requestAnimationFrame(animate);
  }

  image.onload = sync;
  canvas.addEventListener("webglcontextlost", event => {
    event.preventDefault();
    failed = true;
    sync();
  });
  canvas.addEventListener("webglcontextrestored", () => { failed = false; sync(); });
  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    sync();
  }).observe(heading);
  new MutationObserver(sync).observe(document.body, { attributes: true, attributeFilter: ["class"] });
  document.addEventListener("visibilitychange", sync);
  document.addEventListener("portal-theme-change", sync);
  motion.addEventListener("change", sync);
})();
