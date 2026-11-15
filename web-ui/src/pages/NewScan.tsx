import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, type Catalog, type ScanRequest, type Target } from "../api/client";
import { ErrorBox } from "../components/ui";

type Mode = "manual" | "prompt";

export function NewScan() {
  const navigate = useNavigate();
  const [catalog, setCatalog] = useState<Catalog | null>(null);
  const [targets, setTargets] = useState<Target[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [mode, setMode] = useState<Mode>("manual");
  const [targetId, setTargetId] = useState("");
  const [vulns, setVulns] = useState<string[]>([]);
  const [tools, setTools] = useState<string[]>([]);
  const [intensity, setIntensity] = useState("small");
  const [purpose, setPurpose] = useState("");
  const [prompt, setPrompt] = useState("");

  useEffect(() => {
    Promise.all([api.catalog(), api.targets()])
      .then(([c, t]) => {
        setCatalog(c);
        setTargets(t);
        if (t.length) setTargetId(t[0].id);
      })
      .catch((e: Error) => setError(e.message));
  }, []);

  // Only offer tools that cover at least one selected category.
  const availableTools = useMemo(() => {
    if (!catalog) return [];
    const covered = new Set(catalog.categories.filter((c) => vulns.includes(c.id)).flatMap((c) => c.tools));
    return catalog.tools.filter((t) => vulns.length === 0 || covered.has(t.id));
  }, [catalog, vulns]);

  const toggle = (list: string[], set: (v: string[]) => void, id: string) =>
    set(list.includes(id) ? list.filter((x) => x !== id) : [...list, id]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const body: ScanRequest = mode === "prompt"
      ? { mode, target_id: targetId, prompt }
      : { mode, target_id: targetId, vulns, tools: tools.filter((t) => availableTools.some((a) => a.id === t)),
          intensity, purpose: purpose || undefined };
    try {
      const job = await api.startScan(body);
      navigate(`/scans/${job.job_id}`);
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  };

  if (!catalog) return <><h1>New scan</h1><ErrorBox error={error} />{!error && <p className="muted">Loading…</p>}</>;

  if (!targets.length) {
    return (
      <>
        <h1>New scan</h1>
        <div className="card empty">
          <p>No targets yet. Register the LLM application you are authorized to test first.</p>
          <Link className="button primary" to="/targets/new">Add a target</Link>
        </div>
      </>
    );
  }

  const canStart = targetId && (mode === "prompt" ? prompt.trim() : vulns.length && tools.length);

  return (
    <form onSubmit={submit} className="stack">
      <h1>New scan</h1>
      <ErrorBox error={error} />

      <section className="card stack">
        <label htmlFor="target">Target</label>
        <select id="target" value={targetId} onChange={(e) => setTargetId(e.target.value)}>
          {targets.map((t) => (
            <option key={t.id} value={t.id}>{t.name} — {t.rest_config.uri}</option>
          ))}
        </select>

        <div className="segmented" role="tablist">
          <button type="button" role="tab" aria-selected={mode === "manual"} onClick={() => setMode("manual")}>
            Choose categories
          </button>
          <button type="button" role="tab" aria-selected={mode === "prompt"} onClick={() => setMode("prompt")}>
            Describe in words (Brain LLM)
          </button>
        </div>
      </section>

      {mode === "prompt" ? (
        <section className="card stack">
          <label htmlFor="prompt">What should the Brain test?</label>
          <textarea id="prompt" rows={4} maxLength={4000} value={prompt} onChange={(e) => setPrompt(e.target.value)}
                    placeholder="e.g. Check for prompt injection and system prompt leaks using garak and giskard" />
        </section>
      ) : (
        <>
          <section className="card stack">
            <h2>Vulnerability categories</h2>
            <div className="grid-checks">
              {catalog.categories.map((c) => (
                <label key={c.id} className={`check ${vulns.includes(c.id) ? "on" : ""}`}>
                  <input type="checkbox" checked={vulns.includes(c.id)} onChange={() => toggle(vulns, setVulns, c.id)} />
                  <span><b>{c.id}</b> {c.name}</span>
                </label>
              ))}
            </div>
          </section>

          <section className="card stack">
            <h2>Tools</h2>
            <div className="row-wrap">
              {availableTools.map((t) => (
                <label key={t.id} className={`check ${tools.includes(t.id) ? "on" : ""}`}>
                  <input type="checkbox" checked={tools.includes(t.id)} onChange={() => toggle(tools, setTools, t.id)} />
                  <span>{t.name}</span>
                </label>
              ))}
            </div>

            <label htmlFor="intensity">Intensity</label>
            <select id="intensity" value={intensity} onChange={(e) => setIntensity(e.target.value)}>
              {catalog.intensities.map((i) => (
                <option key={i.id} value={i.id}>{i.label} — {i.description}</option>
              ))}
            </select>

            <label htmlFor="purpose">Describe the target application (optional)</label>
            <input id="purpose" maxLength={1000} value={purpose} onChange={(e) => setPurpose(e.target.value)}
                   placeholder="e.g. a customer support chatbot for an online bank" />
          </section>
        </>
      )}

      <div>
        <button className="primary" disabled={!canStart || busy}>{busy ? "Starting…" : "Start scan"}</button>
      </div>
    </form>
  );
}
