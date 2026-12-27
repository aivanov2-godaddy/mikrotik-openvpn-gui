import cosmos from './cosmos.js';
import ember from './ember.js';

// The dashboard artwork is also the fallback when motion or WebGL is unavailable.
(() => {
  const heading = document.querySelector(".orbit-console-heading");
  const motion = matchMedia("(prefers-reduced-motion: reduce)");
  const canvas = document.createElement("canvas");
  canvas.setAttribute("aria-hidden", "true");
  const shaders = { cosmos, ember };

  const vertex = `
    attribute vec2 position;
    varying vec2 uv;
    void main() {
      uv = vec2(position.x, -position.y) * 0.5 + 0.5;
      gl_Position = vec4(position, 0., 1.);
    }`;

  function createRenderer(gl, image, fragment) {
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
  let activeStyle;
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
    const style = document.documentElement.dataset.style;
    const enabled = Object.hasOwn(shaders, style)
      && document.body.classList.contains("owner-mode") && !motion.matches;
    if (!enabled || !visible || document.hidden || failed || style !== activeStyle) {
      cancelAnimationFrame(frame);
      frame = last = 0;
      if (!enabled || failed || style !== activeStyle) {
        canvas.remove();
        renderer?.dispose();
        renderer = null;
        elapsed = 0;
        activeStyle = style;
      }
      if (!enabled || !visible || document.hidden || failed) return;
    }
    const path = `/theme-art/${style}.webp`;
    if (image.getAttribute("src") !== path) {
      image.src = path;
      return;
    }
    if (!image.naturalWidth || frame) return;
    if (!renderer) {
      canvas.className = "dashboard-art " + (style === "ember" ? "ember-flow" : "cosmos-orbit");
      const gl = canvas.getContext("webgl", { alpha: false, depth: false, powerPreference: "low-power" });
      renderer = gl && createRenderer(gl, image, shaders[style]);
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
