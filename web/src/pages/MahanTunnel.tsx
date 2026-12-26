import { useState, type ReactNode } from "react";
import { api, ApiError, fmtTime, t } from "../lib";
import { useConfig, usePoll } from "../store";
import { Check, Chip, ConfirmButton, Empty, Field, Icon, Ltr, Modal, PageHead, Select, StatCard, TextInput, useToast } from "../ui";

// Mahan Tunnel publishes services of this router through our server, for
// lines without a public IP. The server owns the list of services, so edits
// here are live at once and do not go through "Review and apply".

interface TError { code: string; message: string }
interface Service { id: string; name: string; type: string; hostname: string; target_host: string; target_port: number; access: string; enabled: boolean }
interface ServiceStatus extends Service { status: string; detail?: string; risk?: string; consent?: string }
interface TStatus {
  installed: boolean; domain: string; enrolled: boolean; connect: boolean; state: "off" | "connecting" | "connected" | "waiting" | "unknown";
  error?: TError; retry_at?: string; connected_since?: string; latency_ms?: number; device_name?: string;
  subscription_expires_at?: string; grace_until?: string; services: ServiceStatus[];
  ddns: { enabled: boolean; hostname?: string; ip?: string; updated_at?: string; wan_ip?: string; observed_ip?: string; nat: string; error?: TError };
}

const ROOT = "/api/v1/tunnel";

/** Every code in plain words; an unknown one falls back to the server's text. */
const errorText = (e?: { code?: string; message?: string }): string => {
  if (!e) return "";
  const m: Record<string, string> = {
    invalid_token: t("این توکن درست نیست. توکن دستگاه را کامل از پنل کپی کنید؛ با mht_ شروع می‌شود.", "This token is not valid. Copy the whole device token from the panel; it starts with mht_."),
    token_expired: t("مهلت این توکن تمام شده. در پنل برای همین دستگاه توکن تازه بسازید.", "This token has expired. Make a new token for the device in the panel."),
    token_already_used: t("این توکن قبلاً روی یک روتر دیگر استفاده شده. برای این روتر در پنل توکن تازه بسازید.", "Another router already uses this token. Make a new token for this router in the panel."),
    device_revoked: t("این روتر دیگر به حساب شما وصل نیست: دستگاه حذف شده یا روی روتر دیگری رفته است. برای وصل شدن دوباره، از پنل توکن تازه بگیرید.", "This router is no longer linked to your account: the device was removed or moved to another router. Get a new token from the panel to connect again."),
    subscription_expired: t("اشتراک شما تمام شده و سرویس‌ها از بیرون در دسترس نیستند. بعد از تمدید، خودکار وصل می‌شود.", "Your subscription has ended and the services are not reachable from outside. It reconnects by itself after you renew."),
    account_suspended: t("حساب شما موقتاً بسته شده است. با پشتیبانی تماس بگیرید.", "Your account is suspended. Contact support."),
    region_not_allowed: t("این سرویس از محل فعلی روتر در دسترس نیست.", "The service is not available from this router's location."),
    hostname_taken: t("این آدرس عمومی را سرویس دیگری استفاده می‌کند. نام دیگری انتخاب کنید.", "Another service already uses this public hostname. Choose a different one."),
    hostname_not_verified: t("مالکیت این دامنه هنوز در پنل تأیید نشده است.", "You have not verified this domain in the panel yet."),
    plan_limit: t("به سقف سرویس‌های پلن خود رسیده‌اید.", "You have reached the limit of your plan."),
    rate_limited: t("درخواست‌ها زیاد بوده. چند دقیقه صبر کنید.", "Too many requests. Wait a few minutes."),
    session_expired: t("نشست با سرور تمام شد؛ دوباره وصل می‌شود.", "The session with the server ended; it connects again."),
    ddns_not_public: t("این روتر IP عمومی مستقل ندارد، پس DDNS به آن نمی‌رسد. از تانل استفاده کنید.", "This router has no public IP of its own, so DDNS cannot lead to it. Use the tunnel instead."),
    dns_failed: t("نام سرور پیدا نشد. DNS و اینترنت روتر را بررسی کنید.", "The server's name could not be found. Check the router's DNS and internet."),
    server_unreachable: t("سرور جواب نمی‌دهد. اینترنت روتر را بررسی کنید؛ خودکار دوباره تلاش می‌شود.", "The server does not answer. Check the router's internet; it keeps trying by itself."),
    tunnel_failed: t("ارتباط با سرور تانل قطع شد؛ خودکار دوباره وصل می‌شود.", "The connection to the tunnel server was lost; it reconnects by itself."),
    clock_wrong: t("ساعت روتر درست نیست و گواهی سرور تأیید نمی‌شود. ساعت (NTP) را بررسی کنید.", "The router's clock is wrong, so the server's certificate cannot be checked. Check the clock (NTP)."),
    certificate_invalid: t("گواهی سرور معتبر نبود، برای همین روتر وصل نشد.", "The server's certificate is not valid, so the router did not connect."),
    bad_response: t("جواب سرور قابل خواندن نبود. شاید روتر به نسخه‌ی تازه‌تری نیاز دارد.", "The server's answer could not be read. The router may need a newer version."),
    not_enrolled: t("این روتر هنوز به حسابی وصل نشده است.", "This router is not linked to an account yet."),
    domain_not_set: t("دامنه‌ی سرویس هنوز تنظیم نشده است.", "The service domain is not set yet."),
    target_unreachable: t("روتر به این آدرس و پورت نمی‌رسد. روشن بودن دستگاه و شماره‌ی پورت را بررسی کنید.", "The router cannot reach this address and port. Check that the device is on and the port is right."),
    service_changed: t("این سرویس همین حالا در پنل عوض شده است. دوباره نگاهش کنید.", "This service was just changed in the panel. Look at it again."),
    agent_down: t("سرویس ماهان تانل روی این روتر اجرا نمی‌شود.", "The Mahan Tunnel service is not running on this router."),
  };
  return m[e.code || ""] || e.message || t("خطای ناشناخته", "Unknown error");
};
const failure = (e: unknown) => (e instanceof ApiError ? errorText({ code: e.body?.code, message: e.message }) : (e as Error).message);

const asksFirst = (e: unknown): e is ApiError => e instanceof ApiError && ["confirm_management", "confirm_outside"].includes(e.body?.code);

export default function MahanTunnelPage() {
  const [got, refresh, err] = usePoll<TStatus>(`${ROOT}/status`, 4000);
  const toast = useToast();
  const [busy, setBusy] = useState("");
  /** Runs one action; the page shows its result right away. */
  const act = async (name: string, path: string, body?: any, ok?: string, method = "POST") => {
    setBusy(name);
    try {
      await api(ROOT + path, { method, body: body ?? {} });
      if (ok) toast(ok);
      return true;
    } catch (e) {
      toast(failure(e), "error");
      return false;
    } finally {
      setBusy("");
      refresh();
    }
  };
  // Without an answer nothing old is shown as if it were true now.
  const st: TStatus | null = got && err ? { ...got, state: got.enrolled ? "unknown" : "off", error: undefined, latency_ms: undefined, connected_since: undefined, services: got.services.map((s) => (["online", "unreachable", "error"].includes(s.status) ? { ...s, status: "pending" } : s)) } : got;
  const head = (children?: ReactNode) => (
    <PageHead title={t("ماهان تانل", "Mahan Tunnel")} sub={t("سرویس‌های داخل شبکه را بدون IP عمومی و بدون باز کردن پورت، از اینترنت در دسترس بگذارید.", "Reach services inside your network from the internet, without a public IP and without opening a port.")}>{children}</PageHead>
  );
  if (!st) {
    return <>{head()}{err && <div className="card"><Empty icon="alert" title={t("سرویس ماهان تانل روی این روتر اجرا نمی‌شود", "The Mahan Tunnel service is not running on this router")}>{t("اگر روتر را فقط با تعویض فایل‌ها ارتقا داده‌اید، بخش «ارتقا» در راهنمای نصب را ببینید.", "If you upgraded by replacing files, see “Upgrading” in the installation guide.")}</Empty></div>}</>;
  }
  return (
    <div className="space-y-5">
      {head(st.enrolled && (
        <>
          {st.connect
            ? <button className="btn btn-sm" disabled={!!busy} onClick={() => act("conn", "/disconnect")}>{t("قطع اتصال", "Disconnect")}</button>
            : <button className="btn btn-primary btn-sm" disabled={!!busy} onClick={() => act("conn", "/connect")}><Icon name="link" className="size-4" />{t("اتصال", "Connect")}</button>}
          <ConfirmButton question={t("این دستگاه از روتر حذف شود؟ سرویس‌ها از بیرون قطع می‌شوند و برای اتصال دوباره توکن تازه لازم است. تعریف سرویس‌ها در پنل می‌ماند.", "Remove this device from the router? The services stop being reachable, and connecting again needs a new token. The services stay in your panel.")}
            onConfirm={() => act("rm", "/remove", {}, t("دستگاه حذف شد", "Device removed"))}>{t("حذف این دستگاه", "Remove this device")}</ConfirmButton>
        </>
      ))}
      {err && <div className="flex items-start gap-2 rounded-lg border border-talk/30 bg-talk-soft p-3 text-sm text-talk" role="alert"><Icon name="alert" className="mt-0.5 size-4 shrink-0" />{t("سرویس ماهان تانل روی روتر جواب نمی‌دهد؛ وضعیت فعلی معلوم نیست.", "The Mahan Tunnel service on the router does not answer; the current state is unknown.")}</div>}
      {!st.enrolled ? <Enroll st={st} act={act} busy={busy === "enroll"} /> : <StatusCards st={st} />}
      {st.enrolled && st.error?.code === "device_revoked" && <Enroll st={st} act={act} busy={busy === "enroll"} />}
      {st.enrolled && <Services st={st} act={act} refresh={refresh} />}
      <Ddns st={st} act={act} busy={busy === "ddns"} />
      <DomainCard st={st} />
    </div>
  );
}

type Act = (name: string, path: string, body?: any, ok?: string, method?: string) => Promise<boolean>;

function Enroll({ st, act, busy }: { st: TStatus; act: Act; busy: boolean }) {
  const [token, setToken] = useState("");
  const submit = async () => {
    const v = token.trim();
    setToken(""); // used once, kept nowhere
    await act("enroll", "/enroll", { token: v }, t("روتر به حساب شما وصل شد", "The router is linked to your account"));
  };
  return (
    <div className="card p-5">
      <h2 className="card-title">{t("اتصال این روتر", "Connect this router")}</h2>
      <p className="mt-1 text-sm text-ink-3">{t("در پنل ماهان تانل یک دستگاه بسازید و توکن آن را اینجا وارد کنید. رمز پنل هیچ‌وقت روی روتر لازم نیست.", "Add a device in the Mahan Tunnel panel and paste its token here. The router never needs your panel password.")}</p>
      <form className="mt-4 flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); submit(); }}>
        <Field label={t("توکن دستگاه", "Device token")} className="min-w-64 flex-1">
          <input className="input ltr text-left mono" dir="ltr" type="password" autoComplete="off" spellCheck={false} placeholder="mht_…" value={token} onChange={(e) => setToken(e.target.value)} />
        </Field>
        <button className="btn btn-primary" disabled={!token.trim() || busy || !st.domain}><Icon name="link" className="size-4" />{busy ? t("در حال اتصال…", "Connecting…") : t("اتصال", "Connect")}</button>
      </form>
    </div>
  );
}

function StatusCards({ st }: { st: TStatus }) {
  const names = { off: t("خاموش", "Off"), connecting: t("در حال اتصال…", "Connecting…"), connected: t("وصل است", "Connected"), waiting: t("وصل نیست", "Not connected"), unknown: t("نامعلوم", "Unknown") };
  const tone = { off: "off", connecting: "ring", connected: "idle", waiting: "talk", unknown: "off" }[st.state];
  const now = Date.now();
  const end = st.subscription_expires_at ? new Date(st.subscription_expires_at).getTime() : 0;
  const grace = st.grace_until ? new Date(st.grace_until).getTime() : 0;
  const days = Math.ceil((end - now) / 86400000);
  return (
    <>
      {st.error && (
        <div className="flex items-start gap-2 rounded-lg border border-talk/30 bg-talk-soft p-3 text-sm text-talk" role="alert">
          <Icon name="alert" className="mt-0.5 size-4 shrink-0" />
          <div>{errorText(st.error)}</div>
        </div>
      )}
      {!st.error && end > 0 && end < now && now < grace && (
        <div className="rounded-lg border border-ring/40 bg-ring-soft p-3 text-sm">{t(`اشتراک تمام شده؛ سرویس‌ها تا ${fmtTime(st.grace_until!)} کار می‌کنند.`, `The subscription has ended; the services keep working until ${fmtTime(st.grace_until!)}.`)}</div>
      )}
      <div className="grid gap-4 sm:grid-cols-3">
        <StatCard icon="link" tone={tone} label={st.device_name || t("وضعیت", "Status")} value={names[st.state]} sub={st.connected_since ? t(`از ${fmtTime(st.connected_since)}`, `since ${fmtTime(st.connected_since)}`) : undefined} />
        <StatCard icon="clock" label={t("پایان اشتراک", "Subscription ends")} value={end ? new Date(end).toLocaleDateString(t("fa-IR", "en-GB"), { dateStyle: "medium" }) : "—"} sub={end && days >= 0 ? t(`${days.toLocaleString("fa-IR")} روز مانده`, `${days} days left`) : undefined} />
        <StatCard icon="pulse" label={t("تأخیر تا سرور", "Server latency")} value={<Ltr>{st.latency_ms ? `${st.latency_ms.toFixed(st.latency_ms < 10 ? 1 : 0)} ms` : "—"}</Ltr>} />
      </div>
    </>
  );
}

const STATUS: Record<string, [string, () => string]> = {
  online: ["idle", () => t("در دسترس", "Online")],
  pending: ["off", () => t("بررسی نشده", "Not checked")],
  disabled: ["off", () => t("خاموش", "Off")],
  held: ["ring", () => t("منتظر تأیید شما", "Needs your approval")],
  unreachable: ["talk", () => t("مقصد جواب نمی‌دهد", "Target does not answer")],
  invalid: ["talk", () => t("پذیرفته نشد", "Not accepted")],
  error: ["talk", () => t("خطای سرور", "Server error")],
};

const target = (s: Service) => `${s.target_host.includes(":") ? `[${s.target_host}]` : s.target_host}:${s.target_port}`;

function Services({ st, act, refresh }: { st: TStatus; act: Act; refresh: () => void }) {
  const [editing, setEditing] = useState<{ s: Service; base?: Service } | null>(null);
  const [held, setHeld] = useState<ServiceStatus | null>(null);
  const toast = useToast();
  const plain = ({ id, name, type, hostname, target_host, target_port, access, enabled }: Service): Service => ({ id, name, type, hostname, target_host, target_port, access, enabled });
  const test = async (s: Service) => {
    try {
      const r = await api<{ ms: number }>(`${ROOT}/test`, { body: { host: s.target_host, port: s.target_port } });
      toast(t(`${target(s)} جواب داد (${r.ms} ms)`, `${target(s)} answers (${r.ms} ms)`));
    } catch (e) { toast(failure(e), "error"); }
  };
  const toggle = async (s: Service) => {
    try {
      await api(`${ROOT}/services`, { body: { service: { ...plain(s), enabled: !s.enabled }, base: plain(s) } });
    } catch (e) {
      // Turning on a risky service asks first, in the editor.
      if (asksFirst(e)) setEditing({ s: { ...plain(s), enabled: true }, base: plain(s) });
      else toast(failure(e), "error");
    } finally { refresh(); }
  };
  const th = "px-4 py-2 text-start font-medium";
  return (
    <div className="card overflow-x-auto">
      <div className="flex flex-wrap items-center gap-3 border-b border-line px-5 py-3.5">
        <div className="min-w-0 flex-1">
          <h2 className="card-title">{t("سرویس‌ها", "Services")}</h2>
          <p className="mt-0.5 text-xs text-ink-3">{t("تغییرها همان لحظه اعمال می‌شوند و در پنل ماهان تانل هم دیده می‌شوند.", "Changes take effect at once and also show in the Mahan Tunnel panel.")}</p>
        </div>
        <button className="btn btn-primary btn-sm" onClick={() => setEditing({ s: { id: "", name: "", type: "http", hostname: "", target_host: "", target_port: 80, access: "login_required", enabled: true } })}><Icon name="plus" className="size-4" />{t("سرویس جدید", "New service")}</button>
      </div>
      {!st.services.length ? <Empty title={t("هنوز سرویسی تعریف نشده", "No services yet")}>{t("مثلاً دوربین، NAS یا یک صفحه‌ی وب داخلی.", "For example a camera, a NAS or an internal web page.")}</Empty> : (
        <table className="w-full text-sm">
          <thead className="bg-surface-2 text-xs text-ink-3"><tr>
            <th className={th}>{t("نام", "Name")}</th><th className={th}>{t("نوع", "Type")}</th><th className={th}>{t("آدرس عمومی", "Public hostname")}</th>
            <th className={th}>{t("آدرس داخلی", "Internal address")}</th><th className={th}>{t("دسترسی", "Access")}</th><th className={th}>{t("وضعیت", "Status")}</th><th className={th}>{t("فعال", "Enabled")}</th><th />
          </tr></thead>
          <tbody className="divide-y divide-line">
            {st.services.map((s) => {
              const [tone, label] = STATUS[s.status] || STATUS.pending;
              return (
                <tr key={s.id} className={s.enabled ? "" : "opacity-60"}>
                  <td className="px-4 py-2 font-medium">{s.name}</td>
                  <td className="px-4 py-2"><Ltr className="text-xs">{s.type.toUpperCase()}</Ltr></td>
                  <td className="px-4 py-2">{s.type === "tcp" ? <><Ltr className="mono text-xs">{s.hostname}</Ltr><div className="text-xs text-ink-3">{t("فقط با برنامه‌ی ماهان", "Mahan app only")}</div></>
                    : <a className="ltr mono text-xs text-accent hover:underline" href={`https://${encodeURI(s.hostname)}`} target="_blank" rel="noreferrer">{s.hostname}</a>}</td>
                  <td className="px-4 py-2"><Ltr className="mono text-xs">{target(s)}</Ltr></td>
                  <td className="px-4 py-2 text-xs">{s.access === "public" ? t("عمومی", "Public") : t("با ورود", "Login required")}</td>
                  <td className="px-4 py-2">
                    {s.status === "held" ? <button className="btn btn-sm" onClick={() => setHeld(s)}><Icon name="alert" className="size-4 text-ring" />{label()}</button> : <span title={s.detail}><Chip tone={tone}>{label()}</Chip></span>}
                  </td>
                  <td className="px-4 py-2"><input type="checkbox" className="size-4 accent-[var(--accent)]" checked={s.enabled} onChange={() => toggle(s)} aria-label={t(`فعال بودن ${s.name}`, `${s.name} enabled`)} /></td>
                  <td className="whitespace-nowrap px-4 py-2 text-end">
                    <button className="icon-btn" title={t("آزمایش آدرس داخلی", "Test the internal address")} aria-label={t("آزمایش آدرس داخلی", "Test the internal address")} onClick={() => test(s)}><Icon name="pulse" className="size-4" /></button>
                    <button className="icon-btn" title={t("ویرایش", "Edit")} aria-label={t("ویرایش", "Edit")} onClick={() => setEditing({ s: plain(s), base: plain(s) })}><Icon name="edit" className="size-4" /></button>
                    <ConfirmButton className="icon-btn text-talk" question={t(`سرویس «${s.name}» حذف شود؟ از پنل هم پاک می‌شود.`, `Delete “${s.name}”? It is removed from the panel too.`)} onConfirm={() => act("del", `/services/${s.id}`, undefined, undefined, "DELETE")}><Icon name="trash" className="size-4" /></ConfirmButton>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      {editing && <Editor init={editing.s} base={editing.base} domain={st.domain} onClose={() => { setEditing(null); refresh(); }} />}
      {held && (
        <Modal open onClose={() => setHeld(null)} title={t("این سرویس تأیید شما را لازم دارد", "This service needs your approval")}
          footer={<><button className="btn" onClick={() => setHeld(null)}>{t("فعلاً نه", "Not now")}</button>
            <button className="btn btn-danger" onClick={async () => { if (await act("ok", `/services/${held.id}/confirm`, { consent: held.consent })) setHeld(null); }}>{t("خطر را می‌پذیرم، باز شود", "I accept the risk, open it")}</button></>}>
          <RiskWarning s={held} outside={held.risk === "outside"} />
          <p className="mt-3 text-sm">{t("این سرویس از پنل ماهان تانل آمده و تا تأیید شما منتشر نمی‌شود. اگر شما آن را نساخته‌اید، حذفش کنید و رمز پنل را عوض کنید.", "It was added in the Mahan Tunnel panel and is not published until you approve it. If you did not add it, delete it and change your panel password.")}</p>
        </Modal>
      )}
    </div>
  );
}

function RiskWarning({ s, outside }: { s: Service; outside: boolean }) {
  if (outside) return (
    <div className="flex items-start gap-2 rounded-lg border border-talk/30 bg-talk-soft p-3 text-sm text-talk" role="alert">
      <Icon name="alert" className="mt-0.5 size-4 shrink-0" />
      <div>{t("آدرس ", "The address ")}<Ltr className="mono">{target(s)}</Ltr>{t(" در شبکه‌ی داخلی نیست و از پورت WAN می‌گذرد؛ مثلاً مودم جلوی روتر یا دستگاهی در شبکه‌ی اپراتور. فقط اگر این دستگاه مال خودتان است ادامه دهید.", " is not in the internal network. It is reached through the WAN port, for example the modem in front of the router or a device in the provider's network. Continue only if the device is yours.")}</div>
    </div>
  );
  return (
    <div className="flex items-start gap-2 rounded-lg border border-talk/30 bg-talk-soft p-3 text-sm text-talk" role="alert">
      <Icon name="alert" className="mt-0.5 size-4 shrink-0" />
      <div>{t("آدرس ", "The address ")}<Ltr className="mono">{target(s)}</Ltr>{t(" خود همین روتر است. هر کسی که به آدرس عمومی برسد، صفحه‌ی ورود یا سرویس‌های مدیریت روتر را می‌بیند و با یک رمز ضعیف می‌تواند کل شبکه را در دست بگیرد.", " is this router. Anyone who reaches the public hostname sees the router's sign-in page or management services, and with a weak password could take over the whole network.")}</div>
    </div>
  );
}

function Editor({ init, base, domain, onClose }: { init: Service; base?: Service; domain: string; onClose: () => void }) {
  const [s, setS] = useState(init);
  const [warn, setWarn] = useState("");
  const [error, setError] = useState("");
  const [result, setResult] = useState("");
  const [busy, setBusy] = useState(false);
  const set = (p: Partial<Service>) => { setS((x) => ({ ...x, ...p })); setWarn(""); setError(""); setResult(""); };
  const type = (v: string) => set({ type: v, ...(v === "tcp" ? { access: "login_required" } : {}), ...([80, 443].includes(s.target_port) ? { target_port: v === "https" ? 443 : 80 } : {}) });
  // The router checks all of this again; here it is only quicker feedback.
  const bad = !s.name.trim() ? t("نام را وارد کنید.", "Enter a name.")
    : !/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(s.hostname) ? t("آدرس عمومی باید یک نام کامل باشد، مثل camera.example.com.", "The public hostname must be a full name, like camera.example.com.")
      : !/^(\d{1,3}(\.\d{1,3}){3}|[0-9a-fA-F:.]*:[0-9a-fA-F:.]*)$/.test(s.target_host) ? t("آدرس داخلی باید IP باشد، مثل 192.168.1.50.", "The internal address must be an IP, like 192.168.1.50.")
        : !(Number.isInteger(s.target_port) && s.target_port >= 1 && s.target_port <= 65535) ? t("پورت باید بین ۱ تا ۶۵۵۳۵ باشد.", "The port must be 1 to 65535.") : "";
  const save = async (confirm: boolean) => {
    if (bad) { setError(bad); return; }
    setBusy(true);
    try {
      await api(`${ROOT}/services`, { body: { service: { ...s, name: s.name.trim() }, base, confirm } });
      onClose();
    } catch (e) {
      if (asksFirst(e)) setWarn(e.body.code);
      else setError(failure(e));
    } finally { setBusy(false); }
  };
  const test = async () => {
    setResult("…");
    try {
      const r = await api<{ ms: number }>(`${ROOT}/test`, { body: { host: s.target_host, port: s.target_port } });
      setResult(t(`جواب داد (${r.ms} ms)`, `It answers (${r.ms} ms)`));
    } catch (e) { setResult(failure(e)); }
  };
  return (
    <Modal open onClose={onClose} title={init.id ? t("ویرایش سرویس", "Edit service") : t("سرویس جدید", "New service")}
      footer={<><button className="btn" onClick={onClose}>{t("انصراف", "Cancel")}</button>
        {warn ? <button key="risk" className="btn btn-danger" disabled={busy} onClick={() => save(true)}>{t("خطر را می‌پذیرم، باز شود", "I accept the risk, open it")}</button>
          : <button key="save" className="btn btn-primary" disabled={busy} onClick={() => save(false)}>{t("ذخیره", "Save")}</button>}</>}>
      <div className="grid gap-4">
        <Field label={t("نام", "Name")}><TextInput ltr={false} value={s.name} placeholder={t("دوربین دفتر", "Office camera")} onChange={(v) => set({ name: v })} /></Field>
        <div className="grid grid-cols-2 gap-4">
          <Field label={t("نوع سرویس داخلی", "Type of the internal service")}><Select value={s.type} onChange={type} options={[{ value: "http", label: "HTTP" }, { value: "https", label: "HTTPS" }, { value: "tcp", label: "TCP" }]} /></Field>
          <Field label={t("دسترسی", "Access")}>
            <Select value={s.access} onChange={(v) => set({ access: v })} options={s.type === "tcp" ? [{ value: "login_required", label: t("با ورود", "Login required") }] : [{ value: "login_required", label: t("با ورود", "Login required") }, { value: "public", label: t("عمومی، برای همه", "Public, for everyone") }]} />
          </Field>
        </div>
        <Field label={t("آدرس عمومی", "Public hostname")} hint={s.type === "tcp" ? t("سرویس TCP فقط با برنامه‌ی ماهان باز می‌شود، نه با مرورگر.", "A TCP service opens only in the Mahan app, not in a browser.") : t("بازدیدکننده همیشه با HTTPS وصل می‌شود.", "Visitors always connect with HTTPS.")}><TextInput value={s.hostname} placeholder={`camera.${domain || "example.com"}`} onChange={(v) => set({ hostname: v.trim().toLowerCase() })} /></Field>
        <div className="grid grid-cols-[1fr_7rem] gap-4">
          <Field label={t("IP داخلی", "Internal IP")}><TextInput value={s.target_host} placeholder="192.168.88.50" onChange={(v) => set({ target_host: v.trim() })} /></Field>
          <Field label={t("پورت", "Port")}><TextInput type="number" value={s.target_port || ""} onChange={(v) => set({ target_port: Number(v) })} /></Field>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <button className="btn btn-sm" disabled={!s.target_host || !s.target_port} onClick={test}><Icon name="pulse" className="size-4" />{t("آزمایش آدرس داخلی", "Test the internal address")}</button>
          <span className="text-sm text-ink-2" role="status">{result}</span>
        </div>
        <Check label={t("فعال", "Enabled")} checked={s.enabled} onChange={(v) => set({ enabled: v })} />
        {error && <div className="text-sm text-talk" role="alert">{error}</div>}
        {warn && <RiskWarning s={s} outside={warn === "confirm_outside"} />}
      </div>
    </Modal>
  );
}

function Ddns({ st, act, busy }: { st: TStatus; act: Act; busy: boolean }) {
  const d = st.ddns;
  const nat = ["cgnat", "private", "nat"].includes(d.nat);
  const why = d.nat === "cgnat" ? t("اپراتور شما را پشت CGNAT گذاشته است", "Your provider has put you behind CGNAT")
    : d.nat === "private" ? t("آدرس WAN این روتر خصوصی است؛ یک مودم یا روتر دیگر جلوی آن است", "This router's WAN address is private; another modem or router is in front of it")
      : t("اینترنت این روتر را با IP دیگری می‌بیند", "The internet sees this router with a different IP");
  return (
    <div className="card p-5">
      <h2 className="card-title">{t("DDNS، برای روتری که IP عمومی دارد", "DDNS, for a router with a public IP")}</h2>
      <p className="mt-1 text-sm text-ink-3">{t("یک نام ثابت که با عوض شدن IP اینترنت روتر به‌روز می‌شود.", "A fixed name that follows the router when its internet IP changes.")}</p>
      {nat && (
        <div className="mt-3 rounded-lg border border-ring/40 bg-ring-soft p-3 text-sm">
          {why} (<Ltr className="mono">{d.wan_ip}{d.observed_ip && d.observed_ip !== d.wan_ip && ` → ${d.observed_ip}`}</Ltr>). {t("از بیرون نمی‌شود مستقیم به آن رسید، پس به‌جای DDNS از تانل استفاده کنید.", "It cannot be reached directly from outside, so use the tunnel instead of DDNS.")}
        </div>
      )}
      <div className="mt-4 flex flex-wrap items-center gap-x-6 gap-y-3">
        <label className={`flex items-center gap-2 text-sm ${st.enrolled ? "cursor-pointer" : "opacity-60"}`}>
          <input type="checkbox" className="size-4 accent-[var(--accent)]" checked={d.enabled} disabled={busy || !st.enrolled || (nat && !d.enabled)} onChange={() => act("ddns", "/ddns", { enabled: !d.enabled })} />
          {t("DDNS روشن باشد", "Keep the name up to date")}
        </label>
        {!st.enrolled && <span className="text-xs text-ink-3">{t("اول روتر را با توکن دستگاه وصل کنید.", "Connect the router with a device token first.")}</span>}
        {d.enabled && d.hostname && <Ltr className="mono text-sm">{d.hostname}{d.ip && ` → ${d.ip}`}</Ltr>}
        {d.enabled && d.updated_at && <span className="text-xs text-ink-3">{t(`به‌روزشده در ${fmtTime(d.updated_at)}`, `updated ${fmtTime(d.updated_at)}`)}</span>}
      </div>
      {d.error && <div className="mt-3 text-sm text-talk" role="alert">{errorText(d.error)}</div>}
    </div>
  );
}

// The domain is part of the router's configuration (it is in backups), so
// unlike everything above it goes through "Review and apply".
function DomainCard({ st }: { st: TStatus }) {
  const { cfg, edit } = useConfig();
  const saved = cfg?.mahan_tunnel?.domain || "";
  const [v, setV] = useState<string | null>(null);
  const value = v ?? saved;
  return (
    <details className="card p-5" open={!st.domain || undefined}>
      <summary className="cursor-pointer text-sm font-medium">{t("دامنه‌ی سرویس", "Service domain")} {st.domain && <Ltr className="mono ms-2 text-xs text-ink-3">{st.domain}</Ltr>}</summary>
      <p className="mt-2 text-sm text-ink-3">{t("فقط اگر ارائه‌دهنده دامنه‌ی دیگری داده آن را عوض کنید. با عوض شدن دامنه، توکن تازه لازم است.", "Change it only if your provider gave you another domain. A different domain needs a new device token.")}</p>
      <form className="mt-3 flex flex-wrap items-center gap-2" onSubmit={async (e) => {
        e.preventDefault();
        if (await edit((c) => { c.mahan_tunnel = value ? { domain: value } : undefined; }, t("ذخیره شد (هنوز اعمال نشده)", "Saved (not applied yet)"))) setV(null);
      }}>
        <div className="min-w-64 flex-1"><TextInput value={value} placeholder={st.domain || "tunnel.example.com"} onChange={(x) => setV(x.trim().toLowerCase())} /></div>
        <button className="btn" disabled={value === saved}>{t("ذخیره", "Save")}</button>
      </form>
    </details>
  );
}
