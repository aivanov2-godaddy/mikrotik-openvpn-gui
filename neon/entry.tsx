import { Component, lazy, useCallback, Suspense, useState, useSyncExternalStore, type ReactNode } from "react"
import { createRoot } from "react-dom/client"
import Landing from "./components/ui/Landing"

const Scene = lazy(() => import("./components/canvas/Scene"))
const motion = matchMedia("(prefers-reduced-motion: reduce)")
function subscribe(update: () => void) {
  motion.addEventListener("change", update)
  return () => motion.removeEventListener("change", update)
}

class SceneBoundary extends Component<{ children: ReactNode; onFailure: () => void }> {
  state = { failed: false }
  static getDerivedStateFromError() { return {failed: true} }
  componentDidCatch() { this.props.onFailure() }
  render() { return this.state.failed ? null : this.props.children }
}

function Portal({ close }: {close: () => void}) {
  const [mode, setMode] = useState(0)
  const [renderer, setRenderer] = useState(() => {
    const test = document.createElement("canvas").getContext("webgl2")
    if (!test) return "fallback"
    test.getExtension("WEBGL_lose_context")?.loseContext()
    return "loading"
  })
  const reduced = useSyncExternalStore(subscribe, () => motion.matches)
  const ready = useCallback(() => setRenderer("webgl"), [])
  const fail = useCallback(() => setRenderer("fallback"), [])
  return <>
    <div id="neon-scene" data-renderer={renderer} aria-hidden="true">
      {renderer !== "fallback" && <SceneBoundary onFailure={fail}>
        <Suspense fallback={null}><Scene mode={mode} reduced={reduced} onReady={ready} onFailure={fail}/></Suspense>
      </SceneBoundary>}
    </div>
    <Landing onLaunch={close} onMode={setMode}/>
  </>
}

export function mount(host: HTMLElement, close: () => void) {
  const root = createRoot(host, { onUncaughtError: () => queueMicrotask(close) })
  root.render(<Portal close={close} />)
  return () => root.unmount()
}
