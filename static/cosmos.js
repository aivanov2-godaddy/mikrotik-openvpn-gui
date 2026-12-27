export default `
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
