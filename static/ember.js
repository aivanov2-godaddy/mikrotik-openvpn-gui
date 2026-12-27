// Coordinates follow the branching fissures in the uncropped 1400 x 700 artwork.
export default `
  precision highp float;
  varying vec2 uv;
  uniform sampler2D artwork;
  uniform sampler2D grain;
  uniform float phase;

  float noise(vec2 p) {
    return texture2D(grain, p / 64.).r;
  }

  // Stretch the surface along the current and shear it at the cooler banks.
  float molten(vec2 p) {
    // Half-integer scales wrap exactly over the two noise tiles per cycle.
    vec2 eddy = vec2(noise(p * .5), noise(p * .5 + 17.)) - .5;
    p += eddy * vec2(.85, 1.65);
    return .52 * noise(p) + .30 * noise(p * 2.5) + .18 * noise(p * 6.5);
  }

  // A surge pours down the lip. The toe cools last, leaving a dark skin.
  float spill(vec2 p, float reach, float width, float pulse) {
    float depth = p.y / reach;
    float advance = smoothstep(.03, .55, pulse) * (1. - smoothstep(.64, 1., pulse));
    float edge = width * (1. - .59 * clamp(depth, 0., 1.));
    float tip = max(0., p.y - advance * reach);
    return edge * advance - length(vec2(p.x, tip)) - max(0., -p.y);
  }

  void main() {
    vec2 p = uv * vec2(1400., 700.);
    vec3 rock = texture2D(artwork, uv).rgb;
    float heat = max(rock.r - rock.b, 0.);
    if (p.x < 330. || (heat < .04 && p.y < 240.)) {
      gl_FragColor = vec4(rock, 1.);
      return;
    }

    // Incoming flow runs down-left. At the fork a thinner river runs to the right.
    float time = 48. * phase;
    float branch = smoothstep(980., 1040., p.x) * smoothstep(331., 382., p.y);
    float along = mix((p.y - p.x) * .707 + 460., p.x - 1000., branch);
    float across = mix((p.x + p.y - 1360.) * .707, p.y - 355. - .38*(p.x - 1000.), branch);
    float surge = .5 + .5 * sin(along * .023 - time * 3.141593);
    vec2 current = vec2(along * .026 - phase * 128., across * .061);
    float flow = molten(current);
    float crust = molten(current * 1.5 + vec2(phase * 64., 13.));
    float liquid = smoothstep(.24, .65, heat) * smoothstep(.018, .41, rock.g);
    vec2 ripple = vec2(flow - .5, crust - .5);
    vec3 color = texture2D(artwork, uv + liquid * ripple * vec2(.013, .021)).rgb;
    float hot = smoothstep(.28, .76, flow + .22 * (crust - .5) + .16 * (surge - .5));
    color = mix(color, vec3(1., .23, .008), liquid * (1. - hot) * .72);
    color += vec3(.32, .39, .21) * hot * liquid;
    color += vec3(.17, .044, .003) * heat * (surge - .38);

    // Pool at the bend, spread along the ledge, then divide into uneven rivulets.
    float wave = fract(phase * 8.);
    float fork = fract(wave + .61);
    vec2 q = p - vec2(900., 438.);
    q.x += .63*q.y + 13.*sin(q.y*.043) + 6.*sin(q.y*.112);
    vec2 side = p - vec2(1045., 369.);
    side.x -= .98*side.y + 9.*sin(.073*side.y);
    float spillEdge = max(spill(q, 153., 44., wave),
                          spill(q - vec2(46., 7.), 89., 19., fract(wave + .91)));
    spillEdge = max(spillEdge, spill(side, 109., 26., fork));
    // The shallow left bank catches a shorter surge as the main pool recedes.
    vec2 ledge = p - vec2(829., 465.);
    ledge.x += 1.33 * ledge.y - 14. * sin(ledge.y * .065);
    spillEdge = max(spillEdge, spill(ledge, 77., 24., fract(wave + .36)));
    if (spillEdge > -34.) {
      float surface = molten(vec2(p.x*.058, p.y*.041 - phase*128.));
      float edge = spillEdge + (surface - .5) * 16.;
      float inside = smoothstep(-1., 1.5, edge);
      float temperature = smoothstep(-1., 16., edge + 22.*(surface - .49));
      vec3 melt = mix(vec3(.68,.038,.002), vec3(1.,.43,.004), temperature);
      melt += vec3(.1,.44,.28) * smoothstep(.39, .74, surface) * temperature;
      color += vec3(.59,.104,.008) * exp(-.095*abs(edge));
      color = mix(color, melt, inside * (1. - liquid*.68));
    }
    gl_FragColor = vec4(color, 1.);
  }`;
