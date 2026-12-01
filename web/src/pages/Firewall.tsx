import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { clone, fmtBytes, t } from "../lib";
import { useConfig, useNames, usePoll } from "../store";
import type { Rule } from "../types";
import { Check, Chip, ConfirmButton, Empty, Field, Icon, ListInput, Ltr, Modal, PageHead, Select, Tabs, TextInput } from "../ui";

const FILTER_ACTIONS = ["accept", "drop", "reject", "return", "add-src-to-address-list", "add-dst-to-address-list"];
const NAT_ACTIONS = ["masquerade", "src-nat", "dst-nat", "redirect", "accept", "return"];
const MANGLE_ACTIONS = ["mark-connection", "mark-packet", "mark-routing", "change-dscp", "change-ttl", "change-mss", "accept", "drop", "return", "add-src-to-address-list", "add-dst-to-address-list"];
const MANGLE_CHAINS = ["prerouting", "input", "forward", "output", "postrouting"];
const PCC_MODES = ["both-addresses", "src-address", "dst-address", "both-addresses-and-ports", "src-address-and-port", "dst-address-and-port", "both-ports", "src-port", "dst-port"];
const TCP_FLAGS = ["syn", "ack", "fin", "rst", "psh", "urg", "ece", "cwr"];
const CHAINS: Record<Kind, string[]> = { filter: ["input", "forward", "output"], nat: ["srcnat", "dstnat"], mangle: MANGLE_CHAINS };
const ACTIONS: Record<Kind, string[]> = { filter: FILTER_ACTIONS, nat: NAT_ACTIONS, mangle: MANGLE_ACTIONS };
const TAGS: Record<Kind, string> = { filter: "f", nat: "n", mangle: "m" };
const STATES = ["established", "related", "new", "invalid", "untracked"];
const ACTION_TONE: Record<string, string> = { accept: "idle", drop: "talk", reject: "talk", masquerade: "sky", "src-nat": "sky", "dst-nat": "purple", redirect: "purple", "mark-routing": "purple", "mark-connection": "sky", "mark-packet": "sky" };

type Kind = "filter" | "nat" | "mangle";

export default function Firewall() {
  const { tab = "filter" } = useParams();
  const nav = useNavigate();
  return (
    <div className="space-y-4">
      <PageHead title={t("فایروال، NAT و Mangle", "Firewall, NAT & Mangle")} sub={t("مثل /ip firewall در میکروتیک: قانون‌ها به ترتیب از بالا بررسی می‌شوند.", "Like /ip firewall in RouterOS: rules are checked from the top down.")} />
      <Tabs value={tab} onChange={(id) => nav(`/firewall/${id}`)} tabs={[
        { id: "filter", label: t("فیلتر", "Filter"), icon: "shield" },
        { id: "nat", label: "NAT", icon: "route" },
        { id: "mangle", label: "Mangle", icon: "edit" },
        { id: "lists", label: t("لیست آدرس‌ها", "Address lists"), icon: "list" },
      ]} />
      {tab === "lists" ? <AddressLists /> : <RuleTable key={tab} kind={tab === "nat" || tab === "mangle" ? tab : "filter"} />}
    </div>
  );
}

function summary(r: Rule) {
  const parts: string[] = [];
  const io = (p: string, x?: string, l?: string) => x ? `${p}=${x}` : l ? `${p}-list=${l}` : "";
  parts.push(io("in", r.in_interface, r.in_interface_list), io("out", r.out_interface, r.out_interface_list));
  if (r.src_address) parts.push(`src=${r.src_address}`);
  if (r.src_address_list) parts.push(`src-list=${r.src_address_list}`);
  if (r.dst_address) parts.push(`dst=${r.dst_address}`);
  if (r.dst_address_list) parts.push(`dst-list=${r.dst_address_list}`);
  if (r.protocol) parts.push(r.protocol + (r.dst_port ? `:${r.dst_port}` : "") + (r.src_port ? ` sport ${r.src_port}` : ""));
  if (r.connection_state) parts.push(`state=${r.connection_state}`);
  if (r.connection_nat_state) parts.push(`nat-state=${r.connection_nat_state}`);
  if (r.to_address || r.to_port) parts.push(`→ ${r.to_address || ""}${r.to_port ? `:${r.to_port}` : ""}`);
  if (r.connection_mark) parts.push(`conn-mark=${r.connection_mark}`);
  if (r.packet_mark) parts.push(`packet-mark=${r.packet_mark}`);
  if (r.routing_mark) parts.push(`routing-mark=${r.routing_mark}`);
  if (r.dscp) parts.push(`dscp=${r.dscp}`);
  if (r.tcp_flags) parts.push(`tcp-flags=${r.tcp_flags}`);
  if (r.packet_size) parts.push(`size=${r.packet_size}`);
  if (r.src_address_type) parts.push(`src-type=${r.src_address_type}`);
  if (r.dst_address_type) parts.push(`dst-type=${r.dst_address_type}`);
  if (r.per_connection_classifier) parts.push(`pcc=${r.per_connection_classifier}`);
  if (r.address_list) parts.push(`→ list ${r.address_list}${r.address_list_timeout ? ` (${r.address_list_timeout})` : ""}`);
  const to = r.new_connection_mark ?? r.new_packet_mark ?? r.new_routing_mark ?? r.new_dscp ?? r.new_ttl ?? r.new_mss;
  if (to !== undefined) parts.push(`→ ${to}${r.passthrough === false ? "" : " (passthrough)"}`);
  return parts.filter(Boolean).join("  ");
}

function RuleTable({ kind }: { kind: Kind }) {
  const { cfg, edit, status } = useConfig();
  const [counters] = usePoll<Record<string, { packets: number; bytes: number }>>("/api/v1/firewall/counters", 5000);
  const [editing, setEditing] = useState<{ rule: Rule; index: number } | null>(null);
  const [chain, setChain] = useState("all");
  if (!cfg) return null;
  const rules = cfg.firewall?.[kind] || [];
  const chains = CHAINS[kind];
  const tag = TAGS[kind];
  const showCounters = !status?.has_candidate;
  const mutate = (fn: (list: Rule[]) => void, msg?: string) => edit((c) => {
    c.firewall = c.firewall || {};
    const list = (c.firewall[kind] = c.firewall[kind] || []);
    fn(list);
  }, msg);
  const move = (i: number, d: number) => mutate((l) => { const j = i + d; if (j < 0 || j >= l.length) return; [l[i], l[j]] = [l[j], l[i]]; });
  const blank: Rule = kind === "filter" ? { chain: "forward", action: "accept" } : kind === "nat" ? { chain: "srcnat", action: "masquerade" } : { chain: "prerouting", action: "mark-connection" };
  return (
    <div className="space-y-3">
      {kind === "mangle" && <p className="text-sm text-ink-3">{t("مثل /ip firewall mangle در میکروتیک: علامت‌گذاری اتصال، بسته و مسیر (برای جدول‌های مسیریابی در صفحه‌ی مسیریابی)، تغییر DSCP، TTL و MSS. علامت‌ها را در فیلتر و NAT هم می‌شود شرط گذاشت.", "Like /ip firewall mangle in RouterOS: connection, packet and routing marks (routing tables are on the Routing page), DSCP, TTL and MSS changes. Filter and NAT rules can match the marks too.")}</p>}
      <div className="flex flex-wrap items-center gap-2">
        <div className="seg">
          {["all", ...chains].map((c) => <button key={c} aria-pressed={chain === c} onClick={() => setChain(c)}>{c === "all" ? t("همه", "all") : c}</button>)}
        </div>
        <div className="flex-1" />
        {kind === "filter" && <PolicyBox />}
        <button className="btn btn-primary btn-sm" onClick={() => setEditing({ rule: clone(blank), index: -1 })}><Icon name="plus" className="size-4" />{t("قانون جدید", "New rule")}</button>
      </div>
      <div className="card overflow-x-auto">
        {rules.length === 0 ? <Empty title={t("قانونی نیست", "No rules")} /> : (
          <table className="w-full text-sm">
            <thead className="bg-surface-2 text-xs text-ink-3">
              <tr>
                <th className="w-10 px-3 py-2 text-start font-medium">#</th>
                <th className="px-3 py-2 text-start font-medium">chain</th>
                <th className="px-3 py-2 text-start font-medium">action</th>
                <th className="px-3 py-2 text-start font-medium">{t("شرط‌ها", "Match")}</th>
                <th className="px-3 py-2 text-start font-medium">{t("توضیح", "Comment")}</th>
                {showCounters && <th className="px-3 py-2 text-end font-medium">{t("بسته / حجم", "Packets / bytes")}</th>}
                <th className="px-3 py-2" />
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {rules.map((r, i) => (chain !== "all" && r.chain !== chain) ? null : (
                <tr key={i} className={r.disabled ? "opacity-50" : ""}>
                  <td className="px-3 py-2 text-xs text-ink-3"><Ltr>{i}</Ltr></td>
                  <td className="px-3 py-2"><Ltr className="text-xs">{r.chain}</Ltr></td>
                  <td className="px-3 py-2"><Chip tone={ACTION_TONE[r.action] || "accent"}><Ltr>{r.action}</Ltr></Chip>{r.log && <span className="ms-1 text-xs text-ring">log</span>}</td>
                  <td className="max-w-md px-3 py-2"><Ltr className="mono text-xs break-all">{summary(r) || t("همه‌ی بسته‌ها", "all packets")}</Ltr></td>
                  <td className="px-3 py-2 text-xs text-ink-2">{r.comment}</td>
                  {showCounters && <td className="whitespace-nowrap px-3 py-2 text-end text-xs"><Ltr className="mono">{counters?.[`${tag}${i}`] ? `${counters[`${tag}${i}`].packets} / ${fmtBytes(counters[`${tag}${i}`].bytes)}` : "—"}</Ltr></td>}
                  <td className="whitespace-nowrap px-2 py-2 text-end">
                    <button className="icon-btn" title={t("بالا", "Up")} onClick={() => move(i, -1)} disabled={i === 0}><Icon name="up" className="size-4" /></button>
                    <button className="icon-btn" title={t("پایین", "Down")} onClick={() => move(i, 1)} disabled={i === rules.length - 1}><Icon name="down" className="size-4" /></button>
                    <button className="icon-btn" title={t("ویرایش", "Edit")} onClick={() => setEditing({ rule: clone(r), index: i })}><Icon name="edit" className="size-4" /></button>
                    <button className="icon-btn" title={r.disabled ? t("فعال کردن", "Enable") : t("غیرفعال کردن", "Disable")} onClick={() => mutate((l) => { l[i].disabled = !l[i].disabled || undefined; })}><Icon name={r.disabled ? "play" : "x"} className="size-4" /></button>
                    <ConfirmButton className="icon-btn text-talk" question={t(`قانون ${i} حذف شود؟`, `Delete rule ${i}?`)} onConfirm={() => mutate((l) => { l.splice(i, 1); }, t("حذف شد", "Deleted"))}><Icon name="trash" className="size-4" /></ConfirmButton>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      {!showCounters && <p className="text-xs text-ink-3">{t("شمارنده‌ها بعد از اعمال تغییرات دوباره نمایش داده می‌شوند.", "Counters are shown again after the changes are applied.")}</p>}
      {editing && <RuleEditor kind={kind} init={editing.rule} isNew={editing.index < 0} onClose={() => setEditing(null)}
        onSave={(r) => mutate((l) => { if (editing.index < 0) l.push(r); else l[editing.index] = r; }, t("ذخیره شد (هنوز اعمال نشده)", "Saved (not applied yet)"))} />}
    </div>
  );
}

function PolicyBox() {
  const { cfg, edit } = useConfig();
  const p = cfg?.firewall?.policy || {};
  const set = (chain: "input" | "forward" | "output", v: string) => edit((c) => { c.firewall = c.firewall || {}; c.firewall.policy = { ...(c.firewall.policy || {}), [chain]: v || undefined }; });
  return (
    <div className="flex items-center gap-2 text-xs text-ink-3">
      {t("سیاست پیش‌فرض:", "Default policy:")}
      {(["input", "forward", "output"] as const).map((ch) => (
        <label key={ch} className="flex items-center gap-1"><Ltr>{ch}</Ltr>
          <select className="input !w-auto !py-1 text-xs" value={p[ch] || "accept"} onChange={(e) => set(ch, e.target.value === "accept" ? "" : e.target.value)}>
            <option value="accept">accept</option><option value="drop">drop</option>
          </select>
        </label>
      ))}
    </div>
  );
}

function RuleEditor({ kind, init, isNew, onClose, onSave }: { kind: Kind; init: Rule; isNew: boolean; onClose: () => void; onSave: (r: Rule) => Promise<boolean> }) {
  const [r, setR] = useState<Rule>(init);
  const { ifaces, lists, addrLists, connMarks, packetMarks, tables } = useNames();
  const [more, setMore] = useState(!!(r.connection_mark || r.packet_mark || r.routing_mark || r.dscp || r.tcp_flags || r.packet_size || r.src_address_type || r.dst_address_type || r.per_connection_classifier));
  const pcc = (r.per_connection_classifier || "").match(/^([a-z-]+):(\d+)\/(\d+)$/);
  const setPcc = (mode: string, every: string, rem: string) => set({ per_connection_classifier: mode ? `${mode}:${every || 2}/${rem || 0}` : undefined });
  const flags = (r.tcp_flags || "").split(",").filter(Boolean);
  const flagState = (f: string) => flags.includes(f) ? "set" : flags.includes("!" + f) ? "unset" : "";
  const setFlag = (f: string, st: string) => { const rest = flags.filter((x) => x !== f && x !== "!" + f); if (st === "set") rest.push(f); if (st === "unset") rest.push("!" + f); set({ tcp_flags: rest.join(",") || undefined }); };
  const markOpts = (names: string[]) => ["", "no-mark", ...names.flatMap((n) => [n, "!" + n])];
  const set = (p: Partial<Rule>) => setR((x) => ({ ...x, ...p }));
  const chains = CHAINS[kind];
  const actions = ACTIONS[kind];
  const states = (r.connection_state || "").split(",").filter(Boolean);
  const ports = ["tcp", "udp"].includes(r.protocol || "");
  const save = async () => {
    const clean: Rule = JSON.parse(JSON.stringify(r, (k, v) => (v === "" || (v === false && k !== "passthrough") ? undefined : v)));
    if (!(clean.action.startsWith("mark-") || clean.action.startsWith("change-"))) delete clean.passthrough;
    for (const [a, f] of [["mark-connection", "new_connection_mark"], ["mark-packet", "new_packet_mark"], ["mark-routing", "new_routing_mark"], ["change-dscp", "new_dscp"], ["change-ttl", "new_ttl"], ["change-mss", "new_mss"]] as const) if (clean.action !== a) delete clean[f];
    if (await onSave(clean)) onClose();
  };
  const ifSel = (v: string | undefined, on: (x: string) => void) => <Select ltr value={v} onChange={on} options={["", ...ifaces]} />;
  const listSel = (v: string | undefined, on: (x: string) => void) => <Select ltr value={v} onChange={on} options={["", ...lists]} />;
  return (
    <Modal open wide onClose={onClose} title={isNew ? t("قانون جدید", "New rule") : t("ویرایش قانون", "Edit rule")}
      footer={<><button className="btn" onClick={onClose}>{t("انصراف", "Cancel")}</button><button className="btn btn-primary" onClick={save}>{t("ذخیره", "Save")}</button></>}>
      <div className="grid gap-4 sm:grid-cols-3">
        <Field label="Chain"><Select ltr value={r.chain} onChange={(v) => set({ chain: v })} options={chains} /></Field>
        <Field label="Action"><Select ltr value={r.action} onChange={(v) => set({ action: v })} options={actions} /></Field>
        <Field label={t("توضیح", "Comment")}><TextInput ltr={false} value={r.comment} onChange={(v) => set({ comment: v })} /></Field>

        <Field label="In interface">{ifSel(r.in_interface, (v) => set({ in_interface: v, in_interface_list: v ? undefined : r.in_interface_list }))}</Field>
        <Field label="In interface list">{listSel(r.in_interface_list, (v) => set({ in_interface_list: v, in_interface: v ? undefined : r.in_interface }))}</Field>
        <div className="hidden sm:block" />
        <Field label="Out interface">{ifSel(r.out_interface, (v) => set({ out_interface: v, out_interface_list: v ? undefined : r.out_interface_list }))}</Field>
        <Field label="Out interface list">{listSel(r.out_interface_list, (v) => set({ out_interface_list: v, out_interface: v ? undefined : r.out_interface }))}</Field>
        <div className="hidden sm:block" />

        <Field label="Src address" hint={t("IP یا CIDR؛ با ! برعکس", "IP or CIDR; ! negates")}><TextInput value={r.src_address} onChange={(v) => set({ src_address: v })} /></Field>
        <Field label="Src address list"><Select ltr value={r.src_address_list} onChange={(v) => set({ src_address_list: v })} options={["", ...addrLists]} /></Field>
        <Field label="Protocol"><Select ltr value={r.protocol} onChange={(v) => set({ protocol: v, ...(["tcp", "udp"].includes(v) ? {} : { src_port: undefined, dst_port: undefined }) })} options={["", "tcp", "udp", "icmp", "icmpv6", "gre", "esp"]} /></Field>
        <Field label="Dst address"><TextInput value={r.dst_address} onChange={(v) => set({ dst_address: v })} /></Field>
        <Field label="Dst address list"><Select ltr value={r.dst_address_list} onChange={(v) => set({ dst_address_list: v })} options={["", ...addrLists]} /></Field>
        <div className="grid grid-cols-2 gap-2">
          <Field label="Src port"><TextInput value={r.src_port} disabled={!ports} onChange={(v) => set({ src_port: v })} /></Field>
          <Field label="Dst port" hint="80,443 / 1000-2000"><TextInput value={r.dst_port} disabled={!ports} onChange={(v) => set({ dst_port: v })} /></Field>
        </div>

        <Field label="Connection state" className="sm:col-span-2">
          <div className="flex flex-wrap gap-2">
            {STATES.map((s) => (
              <label key={s} className="flex items-center gap-1.5 rounded-md bg-surface-2 px-2 py-1 text-sm">
                <input type="checkbox" className="accent-[var(--accent)]" checked={states.includes(s)} onChange={(e) => set({ connection_state: (e.target.checked ? [...states, s] : states.filter((x) => x !== s)).join(",") || undefined })} /><Ltr>{s}</Ltr>
              </label>
            ))}
          </div>
        </Field>
        <Field label="Connection NAT state"><Select ltr value={r.connection_nat_state} onChange={(v) => set({ connection_nat_state: v })} options={["", "dstnat", "!dstnat", "srcnat", "!srcnat"]} /></Field>

        <div className="sm:col-span-3">
          <button type="button" className="btn btn-sm" onClick={() => setMore(!more)}><Icon name={more ? "up" : "down"} className="size-4" />{t("شرط‌های بیشتر (علامت‌ها، DSCP، PCC …)", "More matchers (marks, DSCP, PCC …)")}</button>
        </div>
        {more && <>
          <Field label="Connection mark" hint={t("نام، no-mark یا !نام", "name, no-mark or !name")}><MarkInput value={r.connection_mark} options={markOpts(connMarks)} onChange={(v) => set({ connection_mark: v })} /></Field>
          <Field label="Packet mark"><MarkInput value={r.packet_mark} options={markOpts(packetMarks)} onChange={(v) => set({ packet_mark: v })} /></Field>
          <Field label="Routing mark"><Select ltr value={r.routing_mark} onChange={(v) => set({ routing_mark: v })} options={markOpts(tables)} /></Field>
          <Field label="Src address type"><Select ltr value={r.src_address_type} onChange={(v) => set({ src_address_type: v })} options={["", "local", "!local", "unicast", "broadcast", "multicast", "!multicast"]} /></Field>
          <Field label="Dst address type" hint={t("!local = مقصد خود روتر نیست", "!local = not to the router itself")}><Select ltr value={r.dst_address_type} onChange={(v) => set({ dst_address_type: v })} options={["", "local", "!local", "unicast", "broadcast", "multicast", "!multicast"]} /></Field>
          <div className="grid grid-cols-2 gap-2">
            <Field label="DSCP" hint="0-63"><TextInput value={r.dscp} onChange={(v) => set({ dscp: v })} /></Field>
            <Field label="Packet size" hint="0-500"><TextInput value={r.packet_size} onChange={(v) => set({ packet_size: v })} /></Field>
          </div>
          <Field label={t("PCC (تقسیم اتصال‌ها)", "PCC (per connection classifier)")} className="sm:col-span-2" hint={t("مثلاً both-addresses، تقسیم بر ۲، باقیمانده‌ی ۰ — برای تقسیم بار بین چند اینترنت", "e.g. both-addresses, every 2, remainder 0 — to share load over several uplinks")}>
            <div className="grid grid-cols-[2fr_1fr_1fr] gap-2">
              <Select ltr value={pcc?.[1] || ""} onChange={(v) => setPcc(v, pcc?.[2] || "2", pcc?.[3] || "0")} options={["", ...PCC_MODES]} />
              <TextInput type="number" value={pcc?.[2]} placeholder="every" disabled={!pcc} onChange={(v) => setPcc(pcc![1], v, pcc![3])} />
              <TextInput type="number" value={pcc?.[3]} placeholder="remainder" disabled={!pcc} onChange={(v) => setPcc(pcc![1], pcc![2], v)} />
            </div>
          </Field>
          {r.protocol === "tcp" && <Field label="TCP flags" className="sm:col-span-3">
            <div className="flex flex-wrap gap-2">
              {TCP_FLAGS.map((f) => (
                <label key={f} className="flex items-center gap-1 rounded-md bg-surface-2 px-2 py-1 text-xs"><Ltr>{f}</Ltr>
                  <select className="input !w-auto !py-0.5 text-xs" value={flagState(f)} onChange={(e) => setFlag(f, e.target.value)}>
                    <option value="">—</option><option value="set">{t("روشن", "set")}</option><option value="unset">{t("خاموش", "not set")}</option>
                  </select>
                </label>
              ))}
            </div>
          </Field>}
        </>}

        {r.action === "mark-connection" && <Field label="New connection mark"><MarkInput value={r.new_connection_mark} options={["", ...connMarks]} onChange={(v) => set({ new_connection_mark: v })} /></Field>}
        {r.action === "mark-packet" && <Field label="New packet mark"><MarkInput value={r.new_packet_mark} options={["", ...packetMarks]} onChange={(v) => set({ new_packet_mark: v })} /></Field>}
        {r.action === "mark-routing" && <Field label="New routing mark" hint={tables.length ? t("جدول مسیریابی", "routing table") : t("اول در صفحه‌ی مسیریابی یک جدول بسازید", "add a routing table on the Routing page first")}><Select ltr value={r.new_routing_mark} onChange={(v) => set({ new_routing_mark: v })} options={["", ...tables]} /></Field>}
        {r.action === "change-dscp" && <Field label="New DSCP" hint="0-63 (46 = EF)"><TextInput type="number" value={r.new_dscp} onChange={(v) => set({ new_dscp: v === "" ? undefined : Number(v) })} /></Field>}
        {r.action === "change-ttl" && <Field label="New TTL" hint="1-255"><TextInput type="number" value={r.new_ttl} onChange={(v) => set({ new_ttl: v === "" ? undefined : Number(v) })} /></Field>}
        {r.action === "change-mss" && <Field label="New MSS" hint={t("عدد یا clamp-to-pmtu؛ پروتکل باید tcp باشد", "a size or clamp-to-pmtu; protocol must be tcp")}><MarkInput value={r.new_mss} options={["", "clamp-to-pmtu", "1360", "1400", "1452"]} onChange={(v) => set({ new_mss: v })} /></Field>}
        {(r.action.startsWith("mark-") || r.action.startsWith("change-")) && <div className="flex items-end pb-2">
          <Check label="Passthrough" hint={t("بعد از این قانون، قانون‌های بعدی هم بررسی شوند", "go on with the next rules after this one")} checked={r.passthrough !== false} onChange={(v) => set({ passthrough: v ? undefined : false })} />
        </div>}

        {["src-nat", "dst-nat"].includes(r.action) && <Field label="To address"><TextInput value={r.to_address} onChange={(v) => set({ to_address: v })} /></Field>}
        {["src-nat", "dst-nat", "redirect", "masquerade"].includes(r.action) && <Field label="To port"><TextInput value={r.to_port} onChange={(v) => set({ to_port: v })} /></Field>}
        {r.action.startsWith("add-") && <>
          <Field label="Address list" hint={t("لیست پویا: آدرس‌ها خودکار اضافه می‌شوند", "Dynamic list: addresses are added automatically")}><TextInput value={r.address_list} onChange={(v) => set({ address_list: v })} /></Field>
          <Field label="Timeout" hint="1h, 30m, 1d"><TextInput value={r.address_list_timeout} onChange={(v) => set({ address_list_timeout: v })} /></Field>
        </>}
        <div className="flex flex-wrap gap-6 sm:col-span-3">
          <Check label={t("ثبت در لاگ", "Log")} checked={!!r.log} onChange={(v) => set({ log: v })} />
          <Check label={t("غیرفعال", "Disabled")} checked={!!r.disabled} onChange={(v) => set({ disabled: v })} />
        </div>
      </div>
    </Modal>
  );
}

// MarkInput is a text box with suggestions: new names can be typed.
function MarkInput({ value, options, onChange }: { value?: string; options: string[]; onChange: (v: string) => void }) {
  const id = "dl-" + options.join("|").replace(/[^a-z0-9]/gi, "").slice(0, 40) + options.length;
  return <>
    <input className="input ltr text-left" dir="ltr" list={id} value={value ?? ""} onChange={(e) => onChange(e.target.value.trim())} />
    <datalist id={id}>{options.filter(Boolean).map((o) => <option key={o} value={o} />)}</datalist>
  </>;
}

function AddressLists() {
  const { cfg, edit } = useConfig();
  const [name, setName] = useState("");
  const lists = cfg?.firewall?.address_lists || {};
  const setList = (k: string, v: string[] | null) => edit((c) => {
    c.firewall = c.firewall || {};
    const m = { ...(c.firewall.address_lists || {}) };
    if (v === null) delete m[k]; else m[k] = v;
    c.firewall.address_lists = Object.keys(m).length ? m : undefined;
  }, t("ذخیره شد (هنوز اعمال نشده)", "Saved (not applied yet)"));
  return (
    <div className="space-y-3">
      <p className="text-sm text-ink-3">{t("لیست‌های ثابت آدرس (IPv4 و IPv6). لیست‌های پویا با قانون‌های add-src-to-address-list پر می‌شوند و این‌جا تعریف نمی‌شوند.", "Static address lists (IPv4 and IPv6). Dynamic lists are filled by add-src-to-address-list rules and are not defined here.")}</p>
      <div className="grid gap-4 md:grid-cols-2">
        {Object.entries(lists).map(([k, v]) => (
          <div key={k} className="card p-4">
            <div className="mb-2 flex items-center justify-between"><span className="font-semibold"><Ltr>{k}</Ltr></span>
              <ConfirmButton className="icon-btn text-talk" question={t(`لیست ${k} حذف شود؟`, `Delete list ${k}?`)} onConfirm={() => setList(k, null)}><Icon name="trash" className="size-4" /></ConfirmButton></div>
            <ListInput value={v} rows={4} onChange={(nv) => setList(k, nv)} placeholder="10.0.0.0/8" />
            <p className="mt-1 text-xs text-ink-3">{t("با خارج شدن از کادر ذخیره می‌شود", "Saved when you leave the box")}</p>
          </div>
        ))}
      </div>
      <div className="flex max-w-md gap-2">
        <TextInput value={name} placeholder={t("نام لیست جدید", "New list name")} onChange={setName} />
        <button className="btn" disabled={!name || !!lists[name]} onClick={() => { setList(name, []); setName(""); }}><Icon name="plus" className="size-4" />{t("افزودن", "Add")}</button>
      </div>
    </div>
  );
}
