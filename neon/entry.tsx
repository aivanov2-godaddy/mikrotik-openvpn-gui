import { Component, lazy, useCallback, useEffect, Suspense, useState, useSyncExternalStore, type ReactNode } from "react"
import { createRoot } from "react-dom/client"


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

function Decoration({host}: {host: HTMLElement}) {
  const [renderer, setRenderer] = useState(() => {
    const test = document.createElement("canvas").getContext("webgl2")
    if (!test) return "fallback"
    test.getExtension("WEBGL_lose_context")?.loseContext()
    return "loading"
  })
  const reduced = useSyncExternalStore(subscribe, () => motion.matches)
  const ready = useCallback(() => setRenderer("webgl"), [])
  const fail = useCallback(() => setRenderer("fallback"), [])
  useEffect(() => { host.dataset.renderer = renderer }, [host, renderer])
  if (renderer === "fallback") return null
  return <SceneBoundary onFailure={fail}>
    <Suspense fallback={null}><Scene reduced={reduced} onReady={ready} onFailure={fail}/></Suspense>
  </SceneBoundary>
}

export function mount(host: HTMLElement) {
  const root = createRoot(host)
  root.render(<Decoration host={host}/>)
  return () => {
    root.unmount()
    delete host.dataset.renderer
  }
}
