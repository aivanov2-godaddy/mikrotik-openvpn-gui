import { useState, useSyncExternalStore } from "react";
import { Activity, ArrowDown, ArrowRight, ArrowUpRight, LockKeyhole, Network, ShieldCheck, UsersRound } from "lucide-react";

type LandingProps = {
  onMode: (mode: number) => void;
  onLaunch: () => void;
};

const capabilities = [
  {
    number: "01",
    icon: UsersRound,
    title: "VPN accounts",
    copy: "Create accounts and assign profiles. Suspend or restore access for one user or a group.",
    detail: "VPN ACCOUNTS / PROFILES",
  },
  {
    number: "02",
    icon: Activity,
    title: "Connection history",
    copy: "See who’s connected. Expand an account to review past sessions, assigned addresses and sampled traffic.",
    detail: "SESSIONS / HISTORY",
  },
  {
    number: "03",
    icon: ShieldCheck,
    title: "Access policies",
    copy: "Set bandwidth limits and session durations. Check router health and review changes in the activity log.",
    detail: "POLICIES / DIAGNOSTICS",
  },
] as const;

const modes = [
  {
    name: "Identity",
    label: "ACCOUNT MANAGEMENT",
    headline: "The right access,\nin the right hands.",
    copy: "Manage VPN users and their profiles in a workspace built for clarity. Account details and access controls stay close at hand.",
    points: ["VPN user management", "Profiles and account access", "Suspend and restore access"],
    icon: LockKeyhole,
  },
  {
    name: "Connections",
    label: "SESSION VISIBILITY",
    headline: "See the shape\nof your network.",
    copy: "Filter by account, period or state. Samples show when a session was observed and where collection gaps occurred.",
    points: ["Observed VPN sessions", "Expandable connection history", "Traffic by observation interval"],
    icon: Activity,
  },
  {
    name: "Control",
    label: "OPERATIONAL OVERSIGHT",
    headline: "Set limits.\nReview changes.",
    copy: "Bring access policies, diagnostics and history together. A practical view of the tools you use to run your portal.",
    points: ["Access policies", "Router and portal diagnostics", "Portal activity history"],
    icon: Network,
  },
] as const;

function observeStatus(update: () => void) {
  const observer = new MutationObserver(update);
  observer.observe(document.getElementById("footer-status")!, { attributes: true, childList: true, subtree: true });
  return () => observer.disconnect();
}

function PortalStatus() {
  const status = document.getElementById("footer-status")!;
  const label = useSyncExternalStore(observeStatus, () => status.textContent?.trim() || "Portal");
  return <span className="neon-footer-note" data-state={status.dataset.state}>{label}</span>;
}

function BrandMark() {
  return (
    <svg className="neon-brand-mark" viewBox="0 0 42 42" fill="none" aria-hidden="true">
      <path d="M21 2.5 37 11.7v18.5L21 39.5 5 30.2V11.7L21 2.5Z" />
      <path d="M12.5 26V15.9L21 11l8.5 4.9V26L21 30.9 12.5 26Z" />
      <path d="M21 11v19.9M12.5 15.9 21 21l8.5-5.1" />
      <circle cx="21" cy="21" r="2.3" />
    </svg>
  );
}

export default function Landing({ onMode, onLaunch }: LandingProps) {
  const [mode, setMode] = useState(0);
  const active = modes[mode];
  const ModeIcon = active.icon;
  function chooseMode(next: number) {
    setMode(next);
    onMode(next);
  }

  return (
    <div className="neon-page tw:relative tw:isolate" data-neon-mode={mode}>
      <a className="neon-skip" href="#neon-main">Skip to content</a>
      <header className="neon-header">
        <div className="neon-header-inner tw:flex tw:items-center">
          <a className="neon-brand tw:flex tw:items-center" href="#neon-top" aria-label="OpenVPN portal, back to top">
            <BrandMark />
            <span className="neon-brand-text"><strong>OPENVPN</strong><small>CONTROL PORTAL</small></span>
          </a>
          <nav className="neon-nav" aria-label="Page navigation">
            <a href="#neon-capabilities">Capabilities</a>
            <a href="#neon-architecture">Architecture</a>
            <a href="#neon-access">Access</a>
          </nav>
          <button className="neon-nav-action" type="button" onClick={onLaunch}>Sign in <ArrowUpRight size={15} aria-hidden="true" /></button>
        </div>
      </header>

      <main id="neon-main">
        <section className="neon-hero" id="neon-top" aria-labelledby="neon-title">
          <div className="neon-hero-inner">
            <div className="neon-hero-copy">
              <p className="neon-eyebrow"><span className="neon-signal" /> MIKROTIK OPENVPN <span className="neon-eyebrow-divider">//</span> CONTROL PORTAL</p>
              <h1 id="neon-title"><span>Your network.</span><span className="neon-title-accent">Supercharged<span className="neon-title-dot">.</span></span></h1>
              <p className="neon-hero-description">Manage VPN access, review connections and download your OpenVPN profile in one place.</p>
              <div className="neon-hero-actions tw:flex tw:items-center">
                <button className="neon-button neon-button-primary" type="button" onClick={onLaunch}>Open portal <ArrowUpRight size={18} aria-hidden="true" /></button>
                <a className="neon-button neon-button-ghost" href="#neon-capabilities">Explore capabilities <ArrowDown size={16} aria-hidden="true" /></a>
              </div>
            </div>
            <div className="neon-hero-bottom">
              <a className="neon-scroll-cue" href="#neon-capabilities"><span className="neon-scroll-line" /> SCROLL TO EXPLORE <ArrowDown size={13} aria-hidden="true" /></a>
              <div className="neon-hero-index" aria-hidden="true"><span>PRIVATE ACCESS</span><i /> <span>01 — 04</span></div>
            </div>
          </div>
        </section>

        <section className="neon-section neon-capabilities" id="neon-capabilities" aria-labelledby="neon-capabilities-title">
          <div className="neon-section-inner">
            <div className="neon-section-heading">
              <div><p className="neon-kicker"><span>01</span> / CAPABILITIES</p><h2 id="neon-capabilities-title">Everything in its <em>orbit.</em></h2></div>
              <p className="neon-heading-aside">From the first profile to the latest session.</p>
            </div>
            <div className="neon-capability-grid tw:grid">
              {capabilities.map(({ number, icon: Icon, title, copy, detail }) => (
                <article className="neon-capability-card" key={number}>
                  <div className="neon-card-top"><span className="neon-card-icon"><Icon size={23} strokeWidth={1.5} aria-hidden="true" /></span><span className="neon-card-number">{number} <span>/ 03</span></span></div>
                  <div className="neon-card-copy"><h3>{title}</h3><p>{copy}</p></div>
                  <div className="neon-card-footer"><span>{detail}</span><ArrowUpRight size={15} aria-hidden="true" /></div>
                </article>
              ))}
            </div>
          </div>
        </section>

        <section className="neon-section neon-architecture" id="neon-architecture" aria-labelledby="neon-architecture-title">
          <div className="neon-section-inner neon-architecture-grid tw:grid">
            <div className="neon-architecture-copy">
              <p className="neon-kicker"><span>02</span> / INSIDE THE PORTAL</p>
              <h2 id="neon-architecture-title">Designed for <em>control.</em></h2>
              <p className="neon-section-description">Explore the essentials of your VPN workspace.</p>
              <div className="neon-tabs" role="tablist" aria-label="Portal capabilities">
                {modes.map((item, index) => (
                  <button className="neon-tab" id={`neon-tab-${index}`} role="tab" type="button" aria-selected={mode === index} aria-controls="neon-mode-panel" tabIndex={mode === index ? 0 : -1} key={item.name} onClick={() => chooseMode(index)} onKeyDown={(event) => {
                    if (event.key !== "ArrowRight" && event.key !== "ArrowLeft" && event.key !== "Home" && event.key !== "End") return;
                    event.preventDefault();
                    const next = event.key === "Home" ? 0 : event.key === "End" ? modes.length - 1 : (index + (event.key === "ArrowRight" ? 1 : -1) + modes.length) % modes.length;
                    chooseMode(next);
                    document.getElementById(`neon-tab-${next}`)?.focus();
                  }}>{item.name}</button>
                ))}
              </div>
              <div className="neon-mode-panel" id="neon-mode-panel" role="tabpanel" aria-labelledby={`neon-tab-${mode}`}>
                <div className="neon-mode-label"><ModeIcon size={17} strokeWidth={1.6} aria-hidden="true" /><span>{active.label}</span></div>
                <h3>{active.headline.split("\n").map((part, index) => <span key={index}>{part}</span>)}</h3>
                <p>{active.copy}</p>
                <ul>{active.points.map(point => <li key={point}><span className="neon-list-mark" aria-hidden="true">↗</span>{point}</li>)}</ul>
              </div>
            </div>
            <div className="neon-scene-caption" aria-hidden="true"><span>BUILT FOR CLARITY</span><span className="neon-caption-line" /><span>OPENVPN / ROUTEROS</span></div>
          </div>
        </section>

        <section className="neon-section neon-access" id="neon-access" aria-labelledby="neon-access-title">
          <div className="neon-section-inner">
            <div className="neon-access-panel">
              <div className="neon-access-glow" aria-hidden="true" />
              <div className="neon-access-copy"><p className="neon-kicker"><span>03</span> / YOUR WORKSPACE</p><h2 id="neon-access-title">Control starts <em>here.</em></h2><p>Sign in to manage your OpenVPN portal.</p></div>
              <button className="neon-button neon-button-primary neon-access-action" type="button" onClick={onLaunch}>Sign in to portal <ArrowRight size={18} aria-hidden="true" /></button>
            </div>
          </div>
        </section>
      </main>

      <footer className="neon-footer">
        <div className="neon-footer-inner">
          <div className="neon-footer-brand"><BrandMark /><span>MIKROTIK OPENVPN <strong>PORTAL</strong></span></div>
          <div className="neon-footer-links"><a href="#neon-capabilities">Capabilities</a><a href="#neon-architecture">Architecture</a><a href="#neon-top">Back to top ↑</a></div>
          <PortalStatus />
        </div>
      </footer>
    </div>
  );
}
