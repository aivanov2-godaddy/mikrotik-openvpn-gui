import { Suspense, useEffect, useMemo, useRef } from "react";
import { Canvas, useFrame, useThree } from "@react-three/fiber";
import { Grid } from "@react-three/drei/core/Grid.js";
import { Sparkles } from "@react-three/drei/core/Sparkles.js";
import { Bloom, EffectComposer } from "@react-three/postprocessing";
import * as THREE from "three";

export type SceneProps = {
  reduced: boolean;
  onReady: () => void;
  onFailure: () => void;
};

const vertex = /* glsl */ `
  varying vec3 vNormal;
  varying vec3 vPosition;
  void main() {
    vNormal = normalize(normalMatrix * normal);
    vPosition = position;
    gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
  }
`;
const fragment = /* glsl */ `
  uniform float uTime;
  uniform vec3 uCyan;
  uniform vec3 uMagenta;
  varying vec3 vNormal;
  varying vec3 vPosition;
  void main() {
    float fresnel = pow(1.0 - abs(normalize(vNormal).z), 2.4);
    float current = sin(vPosition.y * 13.0 + uTime * 1.3 + sin(vPosition.x * 9.0 - uTime)) * .5 + .5;
    float veins = smoothstep(.60, .98, sin(vPosition.x * 17.0 + vPosition.y * 11.0 + uTime * .8) * .5 + .5);
    vec3 glow = mix(uCyan, uMagenta, current * .6 + veins * .19 + .2 * sin(uTime));
    vec3 color = vec3(.005, .025, .04) + glow * (.32 + fresnel * 2.0 + veins * .45 + .18 * sin(uTime));
    gl_FragColor = vec4(color, .94);
  }
`;

function ContextLifecycle({ onReady, onFailure }: Pick<SceneProps, "onReady" | "onFailure">) {
  const gl = useThree((state) => state.gl);
  useEffect(() => {
    const canvas = gl.domElement;
    const lost = (event: Event) => { event.preventDefault(); onFailure(); };
    canvas.addEventListener("webglcontextlost", lost);
    onReady();
    return () => canvas.removeEventListener("webglcontextlost", lost);
  }, [gl, onReady, onFailure]);
  return null;
}

// Procedural studio strip lights give the chrome reflections without an HDR download.
function Studio() {
  const scene = useThree(state => state.scene);
  useEffect(() => {
    const pixels = new Uint8Array(256 * 128 * 4);
    for (let y = 0; y < 128; y++) for (let x = 0; x < 256; x++) {
      const strip = Math.abs(y - 38 - 12 * Math.cos(x * Math.PI / 64)) < 7 || (x % 64 < 6 && y < 92);
      const color = strip ? [210,245,255] : y > 85 ? [92,10,49] : [8,20,36];
      pixels.set([...color, 255], 4 * (y * 256 + x));
    }
    const texture = new THREE.DataTexture(pixels, 256, 128);
    texture.mapping = THREE.EquirectangularReflectionMapping;
    texture.needsUpdate = true;
    scene.environment = texture;
    return () => { scene.environment = null; texture.dispose(); };
  }, [scene]);
  return null;
}

function Torus({ radius, tube, color, glow = false, rotation = [0, 0, 0] }: {
  radius: number; tube: number; color: string; glow?: boolean; rotation?: [number, number, number];
}) {
  return <mesh rotation={rotation}>
    <torusGeometry args={[radius, tube, 12, 144]} />
    {glow
      ? <meshBasicMaterial color={new THREE.Color(color).multiplyScalar(2.4)} toneMapped={false} />
      : <meshStandardMaterial color={color} metalness={.92} roughness={.18} />}
  </mesh>;
}

function OuterHardware({ mobile }: { mobile: boolean }) {
  const sections = mobile ? 16 : 24;
  return <>
    <Torus radius={1.68} tube={.095} color="#091724" />
    <Torus radius={1.79} tube={.013} color="#00eaff" glow />
    <Torus radius={1.54} tube={.012} color="#2db5cf" glow />
    {Array.from({ length: sections }, (_, i) => {
      const a = i / sections * Math.PI * 2;
      return <group key={i} position={[Math.cos(a) * 1.68, Math.sin(a) * 1.68, 0]} rotation={[0, 0, a + Math.PI / 2]}>
        <mesh><boxGeometry args={[.21, .22, .21]} /><meshStandardMaterial color={i % 3 === 0 ? "#253b4a" : "#111e29"} metalness={.9} roughness={.2} /></mesh>
        <mesh position={[0, 0, .111]}><boxGeometry args={[.11, .13, .012]} /><meshStandardMaterial color="#07121b" metalness={.8} roughness={.26} /></mesh>
        {i % 4 === 0 && <mesh position={[0, 0, .125]}><boxGeometry args={[.12, .018, .014]} /><meshBasicMaterial color={new THREE.Color(i % 8 ? "#ff168f" : "#00eaff").multiplyScalar(2)} toneMapped={false} /></mesh>}
      </group>;
    })}
  </>;
}

function QuantumCore({ reduced, mobile }: { reduced: boolean; mobile: boolean }) {
  const outer = useRef<THREE.Group>(null);
  const middle = useRef<THREE.Group>(null);
  const inner = useRef<THREE.Group>(null);
  const root = useRef<THREE.Group>(null);
  const shader = useRef<THREE.ShaderMaterial>(null);
  const mouse = useRef({ x: 0, y: 0 });
  const { size } = useThree();
  const palette = "#00f0ff";
  const uniforms = useMemo(() => ({ uTime: { value: 0 }, uCyan: { value: new THREE.Color("#00f0ff") }, uMagenta: { value: new THREE.Color("#ff007a") } }), []);
  const worldHeight = 2 * Math.tan(THREE.MathUtils.degToRad(42) / 2) * 7;
  const scale = worldHeight * .88 * Math.min(1, size.width / size.height) / 3.65;
  useEffect(() => {
    if (reduced) return;
    const move = (event: PointerEvent) => {
      mouse.current.x = (event.clientX / Math.max(window.innerWidth, 1)) * 2 - 1;
      mouse.current.y = (event.clientY / Math.max(window.innerHeight, 1)) * 2 - 1;
    };
    window.addEventListener("pointermove", move, { passive: true });
    return () => window.removeEventListener("pointermove", move);
  }, [reduced]);
  useFrame((state, delta) => {
    const dt = Math.min(delta, .05);
    if (!reduced) {
      if (outer.current) { outer.current.rotation.z += dt * .10; outer.current.rotation.y = -.48 + Math.sin(state.clock.elapsedTime * .13) * .15; }
      if (middle.current) { middle.current.rotation.z -= dt * .16; middle.current.rotation.y += dt * .08; }
      if (inner.current) { inner.current.rotation.y += dt * .15; inner.current.rotation.z -= dt * .09; }
      if (shader.current) shader.current.uniforms.uTime.value = state.clock.elapsedTime;
      if (root.current) {
        root.current.rotation.y = THREE.MathUtils.lerp(root.current.rotation.y, mouse.current.x * .12, 1 - Math.exp(-dt * 3));
        root.current.rotation.x = THREE.MathUtils.lerp(root.current.rotation.x, -mouse.current.y * .09, 1 - Math.exp(-dt * 3));
      }
    }
  });
  return <group scale={scale} ref={root} rotation={[.1, -.17, -.12]}>
    <group ref={outer} rotation={[.36, -.48, .18]}><OuterHardware mobile={mobile} /></group>
    <group ref={middle} rotation={[1.06, .25, .6]}>
      <Torus radius={1.43} tube={.075} color="#172b3b" />
      <Torus radius={1.53} tube={.014} color="#ff007a" glow />
      <Torus radius={1.34} tube={.008} color={palette} glow />
      {Array.from({ length: 10 }, (_, i) => {
        const a = i / 10 * Math.PI * 2;
        return <mesh key={i} position={[Math.cos(a) * 1.43, Math.sin(a) * 1.43, 0]} rotation={[0, 0, a]}>
          <boxGeometry args={[.13, .22, .15]} /><meshStandardMaterial color="#263749" metalness={.92} roughness={.2} />
        </mesh>;
      })}
    </group>
    <group rotation={[.72, .12, -.46]}>
      <mesh><torusGeometry args={[1.12, .115, 20, 128]} /><meshPhysicalMaterial color="#80ecff" roughness={.15} metalness={.15} transmission={mobile ? .45 : .85} thickness={.5} ior={1.45} transparent opacity={.88} /></mesh>
      <Torus radius={1.19} tube={.009} color="#80f3ff" glow />
      <Torus radius={1.04} tube={.008} color="#ff2a9f" glow />
    </group>
    <group ref={inner} rotation={[.2, .5, .15]}>
      <mesh><icosahedronGeometry args={[.68, mobile ? 2 : 3]} /><shaderMaterial ref={shader} uniforms={uniforms} vertexShader={vertex} fragmentShader={fragment} transparent toneMapped={false} /></mesh>
      <mesh scale={1.08}><icosahedronGeometry args={[.68, 2]} /><meshBasicMaterial color={new THREE.Color(palette).multiplyScalar(1.9)} wireframe transparent opacity={.44} toneMapped={false} /></mesh>
      <mesh scale={.65}><icosahedronGeometry args={[.68, 1]} /><meshBasicMaterial color={new THREE.Color("#ff168f").multiplyScalar(2)} wireframe transparent opacity={.65} toneMapped={false} /></mesh>
      <Torus radius={.88} tube={.011} color={palette} glow rotation={[1.1, .2, .3]} />
      <Torus radius={.92} tube={.009} color="#ff007a" glow rotation={[.1, 1.05, .6]} />
    </group>
    {[0, 1, 2, 3].map((n) => <mesh key={n} position={[Math.cos(n * Math.PI / 2) * .95, Math.sin(n * Math.PI / 2) * .95, .15]}><sphereGeometry args={[.033, 10, 10]} /><meshBasicMaterial color={new THREE.Color(n % 2 ? "#ff32a2" : "#8dfaff").multiplyScalar(2.5)} toneMapped={false} /></mesh>)}
  </group>;
}

function World({ reduced, onReady, onFailure }: SceneProps) {
  const { size } = useThree();
  const mobile = size.width < 320;
  return <>
    <ContextLifecycle onReady={onReady} onFailure={onFailure} />
    <fog attach="fog" args={["#04040a", 6, 22]} />
    <Studio />
    <ambientLight intensity={.32} />
    <directionalLight color="#b7faff" intensity={2.2} position={[4, 5, 7]} />
    <pointLight color="#00f0ff" intensity={24} distance={13} position={[4, 2, 4]} />
    <pointLight color="#ff007a" intensity={20} distance={13} position={[-3, -1, 2]} />
    <QuantumCore reduced={reduced} mobile={mobile} />
    <Grid position={[0, -3.5, 0]} args={[40, 40]} cellSize={.5} cellThickness={.35} cellColor="#1a8795" sectionSize={2} sectionThickness={.6} sectionColor="#0ab6c8" fadeDistance={22} fadeStrength={2.2} infiniteGrid />
    <Sparkles count={mobile ? 90 : 230} scale={[18, 12, 12]} size={1.5} speed={reduced ? 0 : .12} opacity={.36} color="#53eeff" noise={.2} />
    <Sparkles count={mobile ? 20 : 70} scale={[15, 9, 8]} size={1.8} speed={reduced ? 0 : .16} opacity={.5} color="#ff007a" />
    {!mobile && <EffectComposer multisampling={2}><Bloom intensity={.8} luminanceThreshold={1} luminanceSmoothing={.25} mipmapBlur /></EffectComposer>}
  </>;
}

export default function Scene(props: SceneProps) {
  return <Canvas
      aria-hidden="true"
      camera={{ position: [0, 0, 7], fov: 42, near: .1, far: 80 }}
      dpr={[1, 1.5]}
      frameloop={props.reduced ? "demand" : "always"}
      gl={{ alpha: true, antialias: window.innerWidth <= 760, powerPreference: "high-performance" }}
      onCreated={({ gl }) => { gl.setClearColor(0x04040a, 0); gl.toneMapping = THREE.ACESFilmicToneMapping; }}
    ><Suspense fallback={null}><World {...props} /></Suspense></Canvas>;
}
