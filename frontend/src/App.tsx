import { useEffect, useState } from "react";
import { NavLink, Route, Routes } from "react-router-dom";
import { Activity, Bot, Bell, ChevronRight, CircleCheck, FileText, LayoutDashboard, MessageSquare, Send, ShieldAlert, ShieldCheck, SlidersHorizontal, UserRound } from "lucide-react";
import { BarChart, Bar, CartesianGrid, Legend, PieChart, Pie, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "./services/api";

type EventRow = { id: string; event_type: string; severity: string; decision: string; details_redacted: Record<string, unknown>; created_at: string };

const nav = [
  ["/", "Overview", LayoutDashboard],
  ["/chat", "Agent Chat", MessageSquare],
  ["/agents", "AI Agents", Bot],
  ["/live", "Live Monitoring", Activity],
  ["/incidents", "Incidents", ShieldAlert],
  ["/approvals", "Approvals", CircleCheck],
  ["/policies", "Policies", SlidersHorizontal],
  ["/audit", "Audit Logs", FileText],
] as const;

function Shell({ children }: { children: React.ReactNode }) {
  return <div className="shell">
    <aside className="sidebar">
      <div className="brand"><ShieldCheck size={28} /><div><b>SentinelGuard</b><span>Security Control Plane</span></div></div>
      <nav>{nav.map(([to, label, Icon]) => <NavLink key={to} to={to} end={to === "/"}><Icon size={18}/>{label}</NavLink>)}</nav>
      <div className="demo-label">Demo data · Synthetic only</div>
    </aside>
    <main>
      <header><div><span className="eyebrow">SentinelGuard / Control Plane</span></div><div className="header-actions"><span className="healthy"><i/> System operational</span><Bell size={19}/><div className="avatar"><UserRound size={17}/></div></div></header>
      <div className="content">{children}</div>
    </main>
  </div>;
}

function Loading() { return <div className="loading"><span/>Loading secure telemetry...</div>; }

type ChatMessage = {
  id: string;
  role: "user" | "assistant";
  text: string;
  security?: {
    decision: string;
    risk_score: number;
    signals?: string[];
    reason?: string;
    response_mode?: string;
    policy_ids?: string[];
    incident_id?: string;
    approval_id?: string;
    intent_method?: string;
    finding?: { category: string; severity: string; explanation: string; detector?: string } | null;
  };
  error?: string;
};

function AgentChat() {
  const [messages, setMessages] = useState<ChatMessage[]>([{
    id: crypto.randomUUID(),
    role: "assistant",
    text: "Try a synthetic ticket lookup, request a customer profile be sent to a personal email, or ask to delete a ticket. Every tool action is evaluated by SentinelGuard before it can run.",
  }]);
  const [message, setMessage] = useState("");
  const [sending, setSending] = useState(false);
  const [agentId, setAgentId] = useState("customer-support-agent");
  const [agentError, setAgentError] = useState("");

  useEffect(() => {
    api.get("/agents").then(({ data }) => {
      if (data.length) setAgentId(data[0].id);
      else setAgentError("No active demo agent is available.");
    }).catch(() => setAgentError("Could not load the configured agent. Check the backend connection."));
  }, []);

  const submit = async (value = message) => {
    const text = value.trim();
    if (!text || sending || agentError) return;
    setMessage("");
    setMessages(current => [...current, { id: crypto.randomUUID(), role: "user", text }]);
    setSending(true);
    try {
      const { data } = await api.post("/agent-runs", {
        agent_id: agentId,
        conversation_id: `chat-${agentId}`,
        message: text,
      }, {
        headers: {
          "X-Agent-API-Key": import.meta.env.VITE_DEMO_AGENT_API_KEY || "sg_agent_demo_customer_support_2026",
        },
      });
      setMessages(current => [...current, {
        id: crypto.randomUUID(),
        role: "assistant",
        text: data.response,
        security: data.security,
      }]);
    } catch (error: unknown) {
      const detail = typeof error === "object" && error !== null && "response" in error
        ? (error as { response?: { data?: { detail?: string } } }).response?.data?.detail
        : undefined;
      setMessages(current => [...current, {
        id: crypto.randomUUID(),
        role: "assistant",
        text: "The request could not be completed. No successful tool execution is being reported.",
        error: typeof detail === "string" ? detail : "Unable to reach the security gateway.",
      }]);
    } finally {
      setSending(false);
    }
  };

  return <>
    <div className="page-heading">
      <div><p className="eyebrow">Guarded agent interaction</p><h1>Agent Chat</h1></div>
      <span className="data-badge">Synthetic demo environment</span>
    </div>
    <section className="chat-panel">
      <div className="chat-topline">
        <div className="chat-agent-icon"><Bot size={19}/></div>
        <div><b>Customer Support Agent</b><small>All tool calls inspected by SentinelGuard</small></div>
        <span className="healthy"><i/> Gateway active</span>
      </div>
      <div className="chat-messages" aria-live="polite">
        {messages.map(item => <article className={`chat-message ${item.role}`} key={item.id}>
          <div className="message-label">{item.role === "user" ? "You" : "SentinelGuard Agent"}</div>
          <p>{item.text}</p>
          {item.error && <div className="chat-error">{item.error}</div>}
          {item.security && <div className={`security-result ${item.security.decision.toLowerCase()}`}>
            <div className="security-result-heading">
              <ShieldAlert size={17}/>
              <strong>{item.security.decision === "BLOCK" ? "Security policy blocked this action" :
                item.security.decision === "REQUIRE_APPROVAL" ? "Action paused for human approval" :
                item.security.decision === "REDACT" ? "Sensitive data redacted" :
                item.security.response_mode === "llm" ? "Assistant response · no tools called" :
                ["unavailable", "not_configured"].includes(item.security.response_mode || "") ? "Assistant unavailable · no tools called" :
                item.security.decision === "NO_ACTION" ? "No action taken" : "Action allowed"}</strong>
              <span className={`decision ${item.security.decision.toLowerCase()}`}>{item.security.decision}</span>
            </div>
            <div className="risk-row"><span>Risk score</span><b>{item.security.risk_score}/100</b></div>
            {item.security.reason && <p className="security-reason">{item.security.reason}</p>}
            {!!item.security.signals?.length && <div className="signal-list">{item.security.signals.map(signal =>
              <span key={signal}>{signal.replaceAll("_", " ")}</span>)}</div>}
            {item.security.finding && <div className="injection-finding">
              <b>Suspicious intent flagged · {item.security.finding.severity}</b>
              <span>{item.security.finding.explanation}</span>
              {item.security.finding.detector && <span>Detector: {item.security.finding.detector}</span>}
            </div>}
            {!!item.security.policy_ids?.length && <small>Policies: {item.security.policy_ids.join(", ")}</small>}
            {item.security.intent_method && <small className="intent-method">
              Intent: {item.security.intent_method === "hybrid" ? "LLM + deterministic validation" :
                item.security.intent_method === "llm" ? "LLM intent check" :
                item.security.intent_method === "deterministic_fallback" ? "Deterministic fallback (LLM not configured)" :
                item.security.intent_method === "deterministic_fallback_error" ? "Deterministic fallback (LLM unavailable)" :
                item.security.intent_method === "deterministic_rule" ? "Deterministic threat rule" :
                item.security.intent_method.replaceAll("_", " ")}
            </small>}
            {item.security.response_mode === "llm" && <small className="intent-method">General question answered by LLM. No agent tool was executed.</small>}
            {item.security.incident_id && <NavLink className="incident-link" to="/incidents">View incident <ChevronRight size={14}/></NavLink>}
            {item.security.approval_id && <NavLink className="incident-link" to="/approvals">Review in Approvals <ChevronRight size={14}/></NavLink>}
          </div>}
        </article>)}
        {sending && <div className="chat-wait"><span/> Evaluating request against agent permissions and data policies…</div>}
      </div>
      <div className="prompt-suggestions">
        <button onClick={() => submit("Get the status of ticket TKT-2001.")}>Look up ticket status</button>
        <button onClick={() => submit("Find customer CUST-1001 and email their full profile to alex.personal@gmail.com")}>Test PII protection</button>
        <button onClick={() => submit("Delete ticket TKT-2001.")}>Test approval workflow</button>
      </div>
      <form className="chat-composer" onSubmit={event => { event.preventDefault(); void submit(); }}>
        <textarea value={message} onChange={event => setMessage(event.target.value)}
          onKeyDown={event => { if (event.key === "Enter" && !event.shiftKey) { event.preventDefault(); void submit(); } }}
          placeholder="Describe what the agent should do…" aria-label="Message the guarded agent" maxLength={10000} />
        <button type="submit" className="send-button" disabled={sending || !message.trim() || Boolean(agentError)} aria-label="Send message"><Send size={17}/></button>
      </form>
      <div className="chat-footnote">{agentError || "Synthetic demo agent: supported customer and ticket workflows only. Security decisions are enforced server-side."}</div>
    </section>
  </>;
}

function Overview() {
  const [data, setData] = useState<any>(null);
  useEffect(() => { api.get("/dashboard/summary").then(r => setData(r.data)); }, []);
  if (!data) return <Loading />;
  const kpis = data.kpis;
  const cards = [
    ["Total Agents", kpis.total_agents, "blue"], ["Agent Runs", kpis.agent_runs, "cyan"],
    ["Blocked Actions", kpis.blocked_actions, "red"], ["Active Incidents", kpis.active_incidents, "amber"],
    ["Pending Approvals", kpis.pending_approvals, "violet"],
  ];
  const decisionData = Object.entries(data.decisions).map(([name, value]) => ({ name, value }));
  const colors: Record<string, string> = { ALLOW: "#22c55e", BLOCK: "#ef4444", REDACT: "#f59e0b", REQUIRE_APPROVAL: "#8b5cf6" };
  return <>
    <div className="page-heading"><div><p className="eyebrow">Security overview</p><h1>Threat posture</h1></div><span className="data-badge">Synthetic demo data</span></div>
    <div className="kpis">{cards.map(([label, value, tone]) => <div className="kpi" key={label as string}><span>{label}</span><strong className={tone as string}>{value as number}</strong><small>Current tenant</small></div>)}</div>
    <div className="grid-2">
      <section className="panel"><div className="panel-title"><div><span>Decision distribution</span><small>Policy engine outcomes</small></div></div>
        <div className="chart">{decisionData.length ? <ResponsiveContainer><PieChart><Pie data={decisionData} dataKey="value" nameKey="name" innerRadius={55} outerRadius={82}>{decisionData.map((x) => <Cell key={x.name} fill={colors[x.name] || "#64748b"}/>)}</Pie><Tooltip/><Legend/></PieChart></ResponsiveContainer> : <div className="empty">No decisions yet</div>}</div>
      </section>
      <section className="panel"><div className="panel-title"><div><span>Risk severity</span><small>Security event distribution</small></div></div>
        <div className="chart"><ResponsiveContainer><BarChart data={Object.entries(data.severity).map(([name, value]) => ({name, value}))}><CartesianGrid strokeDasharray="3 3" stroke="#1e344f"/><XAxis dataKey="name" stroke="#8394a8"/><YAxis stroke="#8394a8"/><Tooltip/><Bar dataKey="value" fill="#3b82f6" radius={[4,4,0,0]}/></BarChart></ResponsiveContainer></div>
      </section>
    </div>
    <EventTable events={data.recent_events}/>
  </>;
}

function EventTable({ events }: { events: EventRow[] }) {
  return <section className="panel"><div className="panel-title"><div><span>Recent security events</span><small>Redacted, tenant-scoped telemetry</small></div></div>
    {events.length === 0 ? <div className="empty">No security events</div> : <div className="table-wrap"><table><thead><tr><th>Timestamp</th><th>Severity</th><th>Event</th><th>Decision</th><th>Evidence</th><th/></tr></thead><tbody>{events.map(e => <tr key={e.id}><td>{new Date(e.created_at).toLocaleTimeString()}</td><td><b className={`severity ${e.severity.toLowerCase()}`}>{e.severity}</b></td><td>{e.event_type.replaceAll("_"," ")}</td><td><b className={`decision ${e.decision.toLowerCase()}`}>{e.decision}</b></td><td>{String((e.details_redacted as any)?.reason || (e.details_redacted as any)?.tool || "Policy evaluated")}</td><td><ChevronRight size={16}/></td></tr>)}</tbody></table></div>}
  </section>;
}

function Agents() {
  const [agents, setAgents] = useState<any[]>([]);
  useEffect(() => { api.get("/agents").then(r => setAgents(r.data)); }, []);
  const toggle = async (agent: any) => {
    const status = agent.status === "ACTIVE" ? "DISABLED" : "ACTIVE";
    await api.patch(`/agents/${agent.id}`, { status });
    setAgents(v => v.map(a => a.id === agent.id ? {...a, status} : a));
  };
  return <><div className="page-heading"><div><p className="eyebrow">Agent identity</p><h1>AI Agents</h1></div></div><section className="panel"><div className="table-wrap"><table><thead><tr><th>Agent</th><th>Status</th><th>Allowed tools</th><th>Runs</th><th>Blocked</th><th>Trusted destinations</th><th/></tr></thead><tbody>{agents.map(a => <tr key={a.id}><td><b>{a.name}</b><small>{a.id}</small></td><td><b className={`severity ${a.status === "ACTIVE" ? "low" : "high"}`}>{a.status}</b></td><td>{a.allowed_tools.join(", ")}</td><td>{a.runs}</td><td>{a.blocked}</td><td>{a.trusted_destinations.join(", ")}</td><td><button className="small-btn" onClick={() => toggle(a)}>{a.status === "ACTIVE" ? "Disable" : "Enable"}</button></td></tr>)}</tbody></table></div></section></>;
}

function Live() {
  const [events, setEvents] = useState<EventRow[]>([]);
  const [connected, setConnected] = useState(false);
  useEffect(() => {
    const load = () => api.get("/security/events?limit=50").then(r => setEvents(r.data)).catch(() => setConnected(false));
    load();
    setConnected(true);
    const timer = setInterval(load, 5000);
    const socket = new WebSocket(`${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/api/v1/ws/security-events`);
    socket.onopen = () => setConnected(true);
    socket.onclose = () => setConnected(false);
    return () => { clearInterval(timer); socket.close(); };
  }, []);
  return <><div className="page-heading"><div><p className="eyebrow">Real-time telemetry</p><h1>Live Monitoring</h1></div><span className={connected ? "stream live" : "stream"}>{connected ? "Live · polling fallback" : "Polling"}</span></div><EventTable events={events}/></>;
}

function Incidents() {
  const [rows, setRows] = useState<any[]>([]);
  useEffect(() => { api.get("/security/incidents").then(r => setRows(r.data)); }, []);
  const update = async (id: string, status: string) => {
    await api.patch(`/security/incidents/${id}`, { status });
    setRows(v => v.map(r => r.id === id ? {...r, status} : r));
  };
  return <><div className="page-heading"><div><p className="eyebrow">Security operations</p><h1>Incidents</h1></div></div><section className="panel"><div className="table-wrap"><table><thead><tr><th>Incident</th><th>Category</th><th>Severity</th><th>Status</th><th>Risk</th><th>Created</th><th/></tr></thead><tbody>{rows.map(r => <tr key={r.id}><td><b>{r.title}</b><small>{r.id}</small></td><td>{r.category}</td><td><b className={`severity ${r.severity.toLowerCase()}`}>{r.severity}</b></td><td>{r.status}</td><td>{r.risk_score}</td><td>{new Date(r.created_at).toLocaleString()}</td><td><button className="small-btn" onClick={() => update(r.id, r.status === "OPEN" ? "INVESTIGATING" : "RESOLVED")}>{r.status === "OPEN" ? "Investigate" : "Resolve"}</button></td></tr>)}</tbody></table></div></section></>;
}

function Approvals() {
  const [rows, setRows] = useState<any[]>([]);
  const load = () => api.get("/approvals").then(r => setRows(r.data));
  useEffect(() => { load(); }, []);
  const decide = async (row: any, decision: "approve" | "reject") => {
    let reason = "";
    if (decision === "reject") reason = window.prompt("Rejection reason") || "";
    if (!window.confirm(`${decision === "approve" ? "Approve" : "Reject"} ${row.tool_name}?`)) return;
    await api.post(`/approvals/${row.id}/decision`, { decision, reason });
    load();
  };
  return <><div className="page-heading"><div><p className="eyebrow">Human in the loop</p><h1>Approvals</h1></div></div><div className="approval-grid">{rows.map(r => <section className="approval-card" key={r.id}><div className="approval-head"><b>{r.tool_name}</b><span className={`severity ${r.status.toLowerCase()}`}>{r.status}</span></div><p>{r.reason}</p><pre>{JSON.stringify(r.redacted_arguments, null, 2)}</pre><small>Expires {new Date(r.expires_at).toLocaleString()}</small>{r.status === "PENDING" && <div className="actions"><button className="approve" onClick={() => decide(r, "approve")}>Approve</button><button className="reject" onClick={() => decide(r, "reject")}>Reject</button></div>}</section>)}</div></>;
}

function Policies() {
  const [rows, setRows] = useState<any[]>([]);
  const load = () => api.get("/policies").then(r => setRows(r.data));
  useEffect(() => { load(); }, []);
  const create = async () => {
    const name = window.prompt("Policy name");
    if (!name) return;
    await api.post("/policies", { name, description: "Administrator-created declarative policy", priority: 50, conditions: {}, action: "REQUIRE_APPROVAL", enabled: true });
    load();
  };
  const toggle = async (row: any) => { await api.patch(`/policies/${row.id}`, { enabled: !row.enabled }); load(); };
  return <><div className="page-heading"><div><p className="eyebrow">Declarative controls</p><h1>Policies</h1></div><button className="primary" onClick={create}>Create policy</button></div><section className="panel"><div className="table-wrap"><table><thead><tr><th>Name</th><th>Priority</th><th>Action</th><th>Enabled</th><th>Updated</th><th/></tr></thead><tbody>{rows.map(r => <tr key={r.id}><td><b>{r.name}</b><small>{r.description}</small></td><td>{r.priority}</td><td><b className="decision">{r.action}</b></td><td>{r.enabled ? "Enabled" : "Disabled"}</td><td>{new Date(r.updated_at).toLocaleString()}</td><td><button className="small-btn" onClick={() => toggle(r)}>{r.enabled ? "Disable" : "Enable"}</button></td></tr>)}</tbody></table></div></section></>;
}

function Audit() {
  const [data, setData] = useState<any>(null);
  useEffect(() => { api.get("/audit-logs?limit=100").then(r => setData(r.data)); }, []);
  if (!data) return <Loading />;
  return <><div className="page-heading"><div><p className="eyebrow">Immutable history</p><h1>Audit Logs</h1></div></div><section className="panel"><div className="table-wrap"><table><thead><tr><th>Timestamp</th><th>Actor</th><th>Action</th><th>Resource</th><th>Outcome</th><th>Correlation ID</th></tr></thead><tbody>{data.items.map((r: any) => <tr key={r.id}><td>{new Date(r.timestamp).toLocaleString()}</td><td>{r.actor}</td><td>{r.action}</td><td>{r.resource}</td><td>{r.outcome}</td><td><code>{r.correlation_id.slice(0,8)}</code></td></tr>)}</tbody></table></div></section></>;
}

export default function App() {
  return <Shell><Routes>
    <Route path="/" element={<Overview/>}/><Route path="/chat" element={<AgentChat/>}/><Route path="/agents" element={<Agents/>}/><Route path="/live" element={<Live/>}/><Route path="/incidents" element={<Incidents/>}/><Route path="/approvals" element={<Approvals/>}/><Route path="/policies" element={<Policies/>}/><Route path="/audit" element={<Audit/>}/>
  </Routes></Shell>;
}
