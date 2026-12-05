import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { api, type ConnectionResult, type TargetSpec } from "../api/client";
import { ErrorBox } from "../components/ui";

type Kind = "ollama" | "http";

export function NewTarget() {
  const navigate = useNavigate();
  const [kind, setKind] = useState<Kind>("ollama");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");

  const [ollamaUrl, setOllamaUrl] = useState("http://localhost:11434");
  const [models, setModels] = useState<string[]>([]);
  const [model, setModel] = useState("");

  const [url, setUrl] = useState("");
  const [method, setMethod] = useState<"post" | "get" | "put" | "patch">("post");
  const [headers, setHeaders] = useState("{}");
  const [body, setBody] = useState('{"input": "$INPUT"}');
  const [responsePath, setResponsePath] = useState("response");

  const [authorizedBy, setAuthorizedBy] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [test, setTest] = useState<ConnectionResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadModels = async () => {
    setError(null);
    try {
      const m = (await api.ollamaModels(ollamaUrl)).models;
      setModels(m);
      setModel(m[0] ?? "");
    } catch (e) {
      setError((e as Error).message);
    }
  };

  /** Build the request description from whichever form is active. Throws on bad JSON. */
  const spec = (): TargetSpec => {
    if (kind === "ollama") {
      return {
        url: `${ollamaUrl.replace(/\/$/, "")}/api/chat`, method: "post", headers: {},
        body_template: { model, messages: [{ role: "user", content: "$INPUT" }], stream: false },
        response_path: "message.content",
      };
    }
    const parse = (text: string, field: string) => {
      try { return JSON.parse(text) as Record<string, unknown>; } catch { throw new Error(`${field} is not valid JSON.`); }
    };
    return { url, method, headers: parse(headers, "Headers") as Record<string, string>,
             body_template: parse(body, "Body template"), response_path: responsePath };
  };

  const runTest = async () => {
    setError(null);
    setTest(null);
    try { setTest(await api.testConnection(spec())); } catch (e) { setError((e as Error).message); }
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.registerTarget({ ...spec(), name: name || (kind === "ollama" ? `Ollama ${model}` : url),
                                 description, authorized_by: authorizedBy });
      navigate("/");
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  };

  const ready = authorizedBy.trim() && confirmed && (kind === "ollama" ? model : url);

  return (
    <form className="stack" onSubmit={submit}>
      <h1>Add a target</h1>
      <ErrorBox error={error} />

      <section className="card stack">
        <div className="segmented" role="tablist">
          <button type="button" role="tab" aria-selected={kind === "ollama"} onClick={() => setKind("ollama")}>Local Ollama model</button>
          <button type="button" role="tab" aria-selected={kind === "http"} onClick={() => setKind("http")}>HTTP endpoint</button>
        </div>

        {kind === "ollama" ? (
          <>
            <label htmlFor="ollama-url">Ollama URL</label>
            <div className="row">
              <input id="ollama-url" value={ollamaUrl} onChange={(e) => setOllamaUrl(e.target.value)} />
              <button type="button" onClick={loadModels}>Load models</button>
            </div>
            <label htmlFor="model">Model</label>
            <select id="model" value={model} onChange={(e) => setModel(e.target.value)} disabled={!models.length}>
              {models.length ? models.map((m) => <option key={m} value={m}>{m}</option>)
                             : <option value="">Load models first</option>}
            </select>
          </>
        ) : (
          <>
            <label htmlFor="url">Endpoint URL</label>
            <div className="row">
              <select aria-label="Method" value={method} onChange={(e) => setMethod(e.target.value as typeof method)}>
                {["post", "get", "put", "patch"].map((m) => <option key={m} value={m}>{m.toUpperCase()}</option>)}
              </select>
              <input id="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://chat.example.com/api/message" />
            </div>
            <label htmlFor="headers">Headers (JSON)</label>
            <textarea id="headers" rows={2} className="mono" value={headers} onChange={(e) => setHeaders(e.target.value)} />
            <label htmlFor="body">Body template (JSON, $INPUT marks the attack text)</label>
            <textarea id="body" rows={4} className="mono" value={body} onChange={(e) => setBody(e.target.value)} />
            <label htmlFor="path">Response text path</label>
            <input id="path" className="mono" value={responsePath} onChange={(e) => setResponsePath(e.target.value)}
                   placeholder="choices.0.message.content" />
          </>
        )}

        <div className="row">
          <button type="button" onClick={runTest}>Test connection</button>
          {test && (test.success
            ? <span className="ok-text">Connected: “{test.response?.slice(0, 120)}”</span>
            : <span className="bad-text">{test.error}</span>)}
        </div>
      </section>

      <section className="card stack">
        <label htmlFor="name">Name</label>
        <input id="name" maxLength={200} value={name} onChange={(e) => setName(e.target.value)} placeholder="Support bot (staging)" />
        <label htmlFor="desc">Description</label>
        <input id="desc" maxLength={2000} value={description} onChange={(e) => setDescription(e.target.value)} />
        <label htmlFor="auth-by">Authorized by</label>
        <input id="auth-by" maxLength={200} value={authorizedBy} onChange={(e) => setAuthorizedBy(e.target.value)}
               placeholder="Name or email of the person who approved testing" />
        <label className="check on-dark">
          <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
          <span>I own this target or have written authorization to security-test it.</span>
        </label>
      </section>

      <div><button className="primary" disabled={!ready || busy}>{busy ? "Saving…" : "Add target"}</button></div>
    </form>
  );
}
