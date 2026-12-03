import { useEffect, useState, type ReactNode } from "react";
import { clone, t } from "../lib";
import { useConfig, usePoll } from "../store";
import type { CellInfo, Cellular, CellularState } from "../types";
import { Check, Chip, Field, Icon, Ltr, PageHead, Select, TextInput } from "../ui";

const MODES = [
  { value: "", label: t("پیش‌فرض مودم", "Modem default") },
  { value: "5g-4g-3g", label: "5G (SA+NSA) / 4G / 3G" },
  { value: "5g-4g", label: "5G (SA+NSA) / 4G" },
  { value: "5g-sa", label: t("فقط 5G SA", "5G SA only") },
  { value: "5g-nsa", label: "5G NSA / 4G" },
  { value: "4g", label: t("فقط 4G", "4G only") },
  { value: "4g-3g", label: "4G / 3G" },
  { value: "3g", label: t("فقط 3G", "3G only") },
];

const SIM: Record<string, [string, "on" | "off" | "warn"]> = {
  ready: [t("آماده", "Ready"), "on"],
  pin: [t("منتظر PIN", "Waiting for PIN"), "warn"],
  puk: [t("قفل (PUK لازم است)", "Locked (needs PUK)"), "off"],
  absent: [t("سیم‌کارت نیست", "No SIM"), "off"],
  unknown: [t("نامعلوم", "Unknown"), "off"],
};

const REG: Record<string, [string, "on" | "off" | "warn"]> = {
  home: [t("وصل به شبکه", "Registered"), "on"],
  roaming: [t("رومینگ", "Roaming"), "on"],
  searching: [t("در حال جستجوی شبکه", "Searching"), "warn"],
  denied: [t("شبکه رد کرد", "Denied by the network"), "off"],
  none: [t("ثبت نشده", "Not registered"), "off"],
};

function Bars({ n }: { n: number }) {
  return (
    <span className="inline-flex items-end gap-0.5" aria-label={`${n}/5`}>
      {[1, 2, 3, 4, 5].map((i) => (
        <span key={i} className={`w-1.5 rounded-sm ${i <= n ? "bg-[var(--accent)]" : "bg-surface-2"}`} style={{ height: 4 + i * 3 }} />
      ))}
    </span>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return <div className="flex items-center justify-between gap-3 border-b border-line py-2 text-sm last:border-0"><span className="text-ink-3">{label}</span><span>{children}</span></div>;
}

export default function CellularPage() {
  const { cfg, edit } = useConfig();
  const [st] = usePoll<CellularState>("/api/v1/cellular", 10000);
  const [cell] = usePoll<CellInfo>("/api/v1/cellular/cell", 10000);
  const [c, setC] = useState<Cellular | null>(null);
  const [manual, setManual] = useState(false);

  useEffect(() => {
    if (!cfg) return;
    setC(cfg.cellular ? clone(cfg.cellular) : null);
    setManual(!!cfg.cellular?.apn);
  }, [cfg]);
  if (!cfg) return null;

  const set = (p: Partial<Cellular>) => setC((x) => ({ ...(x || {}), ...p }));
  const save = () => edit((cf) => {
    let v: Cellular | undefined = c ? clone(c) : undefined;
    if (v && !manual) { delete v.apn; delete v.username; delete v.password; delete v.auth; delete v.ip_type; }
    if (v) v = JSON.parse(JSON.stringify(v, (_, x) => (x === "" || x === false ? undefined : x)));
    cf.cellular = v;
  }, t("ذخیره شد (هنوز اعمال نشده)", "Saved (not applied yet)"));

  const sim = SIM[st?.sim || "unknown"] || SIM.unknown;
  const reg = REG[st?.registration || "none"] || REG.none;

  return (
    <div className="space-y-5">
      <PageHead title={t("اینترنت 4G/5G", "4G/5G internet")} sub={t("سیم‌کارت و اتصال داده‌ی مودم داخلی", "SIM card and data connection of the built-in modem")}>
        {c && <button className="btn btn-primary btn-sm" onClick={save}><Icon name="check" className="size-4" />{t("ذخیره", "Save")}</button>}
      </PageHead>

      <div className="grid gap-5 lg:grid-cols-2">
        <div className="card p-5">
          <h2 className="card-title mb-2">{t("وضعیت", "Status")}</h2>
          {!st ? <p className="text-sm text-ink-3">…</p> : !st.available ? (
            <p className="text-sm text-ink-3">{t("این دستگاه مودم شناخته‌شده‌ای ندارد.", "This device has no modem the panel knows.")}</p>
          ) : (
            <div>
              <Row label={t("سیم‌کارت", "SIM")}><Chip tone={sim[1] === "warn" ? "off" : sim[1]}>{sim[0]}</Chip></Row>
              {st.home_operator || st.mcc_mnc ? <Row label={t("اپراتور سیم‌کارت", "SIM operator")}><Ltr>{st.home_operator || st.mcc_mnc}</Ltr></Row> : null}
              <Row label={t("شبکه", "Network")}><Chip tone={reg[1] === "warn" ? "off" : reg[1]}>{reg[0]}</Chip></Row>
              {st.operator && <Row label={t("اپراتور فعلی", "Current operator")}><Ltr>{st.operator}</Ltr></Row>}
              {st.network && <Row label={t("نوع شبکه", "Network type")}><Ltr>{st.network}</Ltr></Row>}
              <Row label={t("سیگنال", "Signal")}>
                <span className="flex items-center gap-2"><Bars n={st.bars} />
                  <Ltr className="text-xs text-ink-3">{st.rsrp_dbm ? `RSRP ${st.rsrp_dbm} dBm` : st.rssi_dbm ? `RSSI ${st.rssi_dbm} dBm` : t("بدون سیگنال", "no signal")}</Ltr></span>
              </Row>
              {(st.rsrq_db || st.sinr_db) ? <Row label={t("کیفیت سیگنال", "Signal quality")}><Ltr className="text-xs">{[st.rsrq_db ? `RSRQ ${st.rsrq_db} dB` : "", st.sinr_db ? `SINR ${st.sinr_db} dB` : ""].filter(Boolean).join("  ·  ")}</Ltr></Row> : null}
              {(st.apn_network || st.apn) && <Row label="APN"><Ltr>{st.apn_network || st.apn}</Ltr></Row>}
              <Row label={t("آدرس اینترنت", "Internet address")}>{st.address ? <Ltr>{st.address} ({st.interface})</Ltr> : <span className="text-ink-3">{t("وصل نیست", "not connected")}</span>}</Row>
              {st.dns && st.dns.length > 0 && <Row label={t("DNS اپراتور", "Operator DNS")}><Ltr>{st.dns.join(", ")}</Ltr></Row>}
            </div>
          )}
        </div>

        {st?.available && cell && (cell.band || cell.pci) && (
          <div className="card order-last p-5 lg:col-span-2">
            <h2 className="card-title mb-2">{t("سلول و سیگنال (آنتن)", "Cell and signal (antenna)")}</h2>
            <div className="grid gap-x-8 lg:grid-cols-2">
              <div>
                <Row label={t("شبکه", "Network")}><Ltr>{[cell.network, cell.operator, cell.plmn].filter(Boolean).join(" · ")}</Ltr></Row>
                <Row label={t("باند و پهنای باند", "Band and width")}><Ltr>{cell.band}{cell.bandwidth_mhz ? ` · ${cell.bandwidth_mhz} MHz` : ""}</Ltr></Row>
                <Row label="EARFCN / PCI"><Ltr>{cell.earfcn || "—"} / {cell.pci || "—"}</Ltr></Row>
                <Row label={t("شناسه‌ی سلول", "Cell ID")}><Ltr>{cell.cell_id || "—"}{cell.enodeb_id ? ` (eNB ${cell.enodeb_id})` : ""}</Ltr></Row>
                <Row label="TAC"><Ltr>{cell.tac || "—"}</Ltr></Row>
              </div>
              <div>
                <Row label="RSRP / RSRQ"><Ltr>{cell.rsrp ? `${cell.rsrp} dBm` : "—"} / {cell.rsrq ? `${cell.rsrq} dB` : "—"}</Ltr></Row>
                <Row label="RSSI / SINR"><Ltr>{cell.rssi ? `${cell.rssi} dBm` : "—"} / {cell.sinr ? `${cell.sinr} dB` : "—"}</Ltr></Row>
                <Row label="CQI"><Ltr>{cell.cqi || "—"}</Ltr></Row>
                {cell.ca && <Row label={t("تجمیع حامل (CA)", "Carrier aggregation")}><Ltr>{cell.ca}</Ltr></Row>}
                {cell.nr && <Row label="5G"><Ltr className="text-xs">{[cell.nr.band, cell.nr.bandwidth_mhz && `${cell.nr.bandwidth_mhz} MHz`, cell.nr.pci && `PCI ${cell.nr.pci}`, cell.nr.rsrp && `RSRP ${cell.nr.rsrp}`, cell.nr.sinr && `SINR ${cell.nr.sinr}`].filter(Boolean).join(" · ")}</Ltr></Row>}
              </div>
            </div>
            <p className="mt-2 text-xs text-ink-3">{t("این مودم آنتن قابل‌انتخاب ندارد (صفحه‌ی خود مودم هم برای X28 Pro گزینه‌ای نمی‌دهد)؛ اینجا وضعیت سلول و سیگنال آنتن‌ها را می‌بینید.", "This modem has no switchable antennas (its own page offers none for the X28 Pro); this shows the cell and antenna signal.")}</p>
          </div>
        )}

        {st?.available && (
          <div className="card order-last p-5 lg:col-span-2">
            <h2 className="card-title mb-2">{t("اطلاعات مودم و سیم‌کارت", "Modem and SIM information")}</h2>
            <div className="grid gap-x-8 lg:grid-cols-2">
              <div>
                <Row label="IMEI"><Ltr>{st.imei || "—"}</Ltr></Row>
                <Row label={t("فریم‌ور مودم", "Modem firmware")}><Ltr className="text-xs">{st.modem_firmware || "—"}</Ltr></Row>
                <Row label={t("نوع شبکه‌ی انتخابی", "Network mode code")}><Ltr>{st.mode_code || "—"}</Ltr></Row>
              </div>
              <div>
                <Row label="IMSI"><Ltr>{st.imsi || "—"}</Ltr></Row>
                <Row label="ICCID"><Ltr>{st.iccid || "—"}</Ltr></Row>
                <Row label={t("شماره‌ی سیم‌کارت", "SIM number")}><Ltr>{st.number || t("سیم‌کارت شماره را نمی‌دهد", "not stored on the SIM")}</Ltr></Row>
              </div>
            </div>
          </div>
        )}

        <div className="card space-y-4 p-5">
          <h2 className="card-title">{t("تنظیمات", "Settings")}</h2>
          {!c ? (
            <div className="space-y-3">
              <p className="text-sm text-ink-2">{t("اتصال الان با تنظیمات خود مودم کار می‌کند (APN خودکار برای سیم‌کارت). برای تغییر از این پنل، دکمه را بزنید.", "The connection now runs on the modem's own settings (automatic APN for the SIM). Press the button to manage it here.")}</p>
              <button className="btn btn-primary btn-sm" onClick={() => setC({})}><Icon name="signal" className="size-4" />{t("مدیریت از این پنل", "Manage from this panel")}</button>
            </div>
          ) : (
            <>
              <Check label={t("اتصال داده روشن باشد", "Mobile data on")} checked={!c.data_off} onChange={(v) => set({ data_off: !v || undefined })} />
              <Check label={t("رومینگ داده مجاز باشد", "Allow data roaming")} checked={!!c.roaming} onChange={(v) => set({ roaming: v || undefined })} />
              <Field label={t("نوع شبکه", "Network mode")}><Select value={c.network_mode || ""} onChange={(v) => set({ network_mode: v || undefined })} options={MODES} /></Field>
              <Field label="APN">
                <Select value={manual ? "manual" : "auto"} onChange={(v) => setManual(v === "manual")}
                  options={[{ value: "auto", label: t("خودکار (از روی سیم‌کارت)", "Automatic (from the SIM)") }, { value: "manual", label: t("دستی", "Manual") }]} />
              </Field>
              {manual && <>
                <Field label={t("نام APN", "APN name")} hint={t("مثل mtnirancell یا mcinet", "e.g. mtnirancell or mcinet")}><TextInput value={c.apn} onChange={(v) => set({ apn: v })} /></Field>
                <div className="grid gap-3 sm:grid-cols-2">
                  <Field label={t("نام کاربری", "User name")}><TextInput value={c.username} onChange={(v) => set({ username: v })} /></Field>
                  <Field label={t("رمز", "Password")}><TextInput type="password" value={c.password} onChange={(v) => set({ password: v })} /></Field>
                  <Field label={t("احراز هویت", "Authentication")}>
                    <Select value={c.auth || "none"} onChange={(v) => set({ auth: v === "none" ? undefined : v as Cellular["auth"] })}
                      options={[{ value: "none", label: t("هیچ", "None") }, { value: "pap", label: "PAP" }, { value: "chap", label: "CHAP" }, { value: "pap-chap", label: "PAP/CHAP" }]} />
                  </Field>
                  <Field label={t("نوع IP", "IP type")}>
                    <Select value={c.ip_type || "ipv4"} onChange={(v) => set({ ip_type: v === "ipv4" ? undefined : v as Cellular["ip_type"] })}
                      options={[{ value: "ipv4", label: "IPv4" }, { value: "ipv6", label: "IPv6" }, { value: "ipv4v6", label: "IPv4/IPv6" }]} />
                  </Field>
                </div>
              </>}
              <Field label={t("PIN سیم‌کارت", "SIM PIN")} hint={t("فقط اگر سیم‌کارت PIN دارد. هر PIN فقط یک بار امتحان می‌شود تا سیم‌کارت قفل نشود.", "Only if the SIM has a PIN. Each PIN is tried once, so the SIM cannot get locked.")}>
                <TextInput type="password" value={c.pin} onChange={(v) => set({ pin: v.replace(/\D/g, "") })} />
              </Field>
              <p className="text-xs text-ink-3">{t("اعمال تغییرات، اتصال داده را چند ثانیه قطع و دوباره وصل می‌کند.", "Applying a change drops the data connection for a few seconds.")}</p>
              <button className="btn btn-sm btn-danger" onClick={() => setC(null)}><Icon name="undo" className="size-4" />{t("واگذاری به تنظیمات خود مودم", "Leave to the modem's own settings")}</button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
