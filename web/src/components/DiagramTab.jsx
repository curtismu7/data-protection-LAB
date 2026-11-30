import { useEffect, useMemo, useState } from "react";
import PatternDiagram from "./PatternDiagram";
import { getJson } from "../api";

const NAMES = [["inspection-flow", "Inspection in and out"], ["sealed-prompt", "Sealed to your key"]];

/** C1 (spec #742): the engine's hops, mapped to the diagram box that plays their role, per diagram.
 * The hop's request URL (or its role field) names the stage. A hop that maps nowhere draws nothing. */
const HOP_BOX = {
  "inspection-flow": [
    [/api\/evaluate|Client to the gateway/, "gw"],
    [/inspection engine|Gateway to the inspection/, "ins"],
    [/Upstream MCP|frames/, "up"],
  ],
  "sealed-prompt": [
    [/api\/evaluate|Client to the gateway/, "gw"],
    [/record store|seal/, "store"],
    [/console|key/, "console"],
  ],
};

export function hopBox(h, diagramName) {
  const blob = JSON.stringify(h?.request ?? "") + " " + String(h?.label ?? "");
  for (const [re, box] of HOP_BOX[diagramName] ?? []) if (re.test(blob)) return box;
  return null;
}

export function hopCalls(hops, diagramName) {
  if (!Array.isArray(hops)) return [];
  return hops
    .map((h) => {
      const box = hopBox(h, diagramName);
      return box ? { box, hop: { title: h.label, fact: h.label, verdict: h.verdict ?? "ok", request: h.request, response: h.response } } : null;
    })
    .filter(Boolean);
}


// Diagrams are diagram-studio/1 data loaded by name from the server (rule 17); nothing is drawn from hand-built nodes here.
export default function DiagramTab({ vertical, resetSignal, run = null }) {
  const [pattern, setPattern] = useState(null);
  const [error, setError] = useState(null);
  const [name, setName] = useState("inspection-flow");
  useEffect(() => { setPattern(null); getJson(`/api/diagram?vertical=${encodeURIComponent(vertical)}&name=${name}`).then(setPattern, (e) => setError(e.message)); }, [vertical, name]);
  // The detect tab's last run's hops ride on the first free arrow leaving the box that plays their role (C1).
  const withHops = useMemo(() => {
    if (!pattern) return null;
    const calls = hopCalls(run?.hops, name);
    if (!calls.length) return pattern;
    const steps = pattern.steps.map((st) => ({ ...st }));
    for (const c of calls) {
      for (const st of steps) if (st.from === c.box && !st.hop) { st.hop = c.hop; break; }
    }
    return { ...pattern, steps };
  }, [pattern, run, name]);
  if (error) return <p className="field-error" role="alert">Could not load the diagram ({error}).</p>;
  return (
    <>
      <div className="seg" role="group" aria-label="Diagram">
        {NAMES.map(([id, label]) => <button key={id} type="button" aria-pressed={name === id} onClick={() => setName(id)} data-testid={`dg-${id}`}>{label}</button>)}
      </div>
      {withHops ? <PatternDiagram key={name} pattern={withHops} resetSignal={resetSignal} /> : <p className="muted">Loading...</p>}
    </>
  );
}
