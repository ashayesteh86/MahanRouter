import { useEffect, useState } from "react";
import { clone, t } from "../lib";
import { useConfig, usePoll } from "../store";
import type { WiFi, WiFiRadio, WiFiRadioState, WiFiSecurity } from "../types";
import { Check, Chip, Empty, Field, Icon, Ltr, PageHead, Select, TextInput } from "../ui";

const BANDS: { band: "2g" | "5g"; label: string }[] = [
  { band: "2g", label: "2.4 GHz" },
  { band: "5g", label: "5 GHz" },
];

const SECURITY: { value: WiFiSecurity; label: string }[] = [
  { value: "wpa2", label: "WPA2-PSK" },
  { value: "wpa2-wpa3", label: "WPA2/WPA3-PSK" },
  { value: "wpa3", label: "WPA3-SAE" },
  { value: "wpa-wpa2", label: "WPA/WPA2-PSK" },
  { value: "open", label: t("باز (بدون رمز)", "Open (no password)") },
];

const CH2 = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
const CH5 = [0, 36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165];

export default function WiFiPage() {
  const { cfg, edit } = useConfig();
  const [live] = usePoll<{ radios: WiFiRadioState[] }>("/api/v1/wifi", 5000);
  const [w, setW] = useState<WiFi | null>(null);
  const [show, setShow] = useState<Record<string, boolean>>({});

  useEffect(() => {
    if (cfg) setW(cfg.wifi ? clone(cfg.wifi) : null);
  }, [cfg]);
  if (!cfg) return null;

  const radios = live?.radios || [];
  const liveOf = (band: string) => radios.find((r) => r.band === band);

  // First use: start from what the modem broadcasts now.
  const takeOver = () => {
    setW({
      radios: radios.map((r) => ({
        band: r.band, ssid: r.ssid, password: r.password || undefined, security: r.security,
        hidden: r.hidden || undefined, channel: r.channel || undefined, disabled: r.up ? undefined : true,
      })),
    });
  };
  const setRadio = (band: string, p: Partial<WiFiRadio>) =>
    setW((x) => x && { ...x, radios: x.radios.map((r) => (r.band === band ? { ...r, ...p } : r)) });

  const save = () => edit((c) => {
    c.wifi = w ? JSON.parse(JSON.stringify(w, (_, v) => (v === "" ? undefined : v))) : undefined;
  }, t("ذخیره شد (هنوز اعمال نشده)", "Saved (not applied yet)"));

  return (
    <div className="space-y-5">
      <PageHead title="Wi‑Fi" sub={t("شبکه‌ی اصلی هر باند رادیوی داخلی مودم", "The main network of each band of the built-in radio")}>
        {w && <button className="btn btn-primary btn-sm" onClick={save}><Icon name="check" className="size-4" />{t("ذخیره", "Save")}</button>}
      </PageHead>

      {!w && (
        <div className="card p-5">
          {radios.length === 0 ? (
            <Empty icon="wifi" title={t("رادیوی Wi‑Fi پیدا نشد", "No Wi-Fi radio found")}>
              {t("این دستگاه رادیوی شناخته‌شده‌ای ندارد.", "This device has no radio the panel knows how to drive.")}
            </Empty>
          ) : (
            <div className="space-y-3">
              <p className="text-sm text-ink-2">{t("Wi‑Fi الان با تنظیمات خود مودم کار می‌کند. با دکمه‌ی زیر، تنظیمات فعلی به این پنل منتقل می‌شود و از این به بعد از همین‌جا مدیریت می‌شود.", "Wi-Fi now runs on the modem's own settings. The button below copies the current settings here; from then on this panel manages it.")}</p>
              <ul className="space-y-1 text-sm">
                {radios.map((r) => (
                  <li key={r.band} className="flex items-center gap-2">
                    <Chip tone={r.up ? "on" : "off"}><Ltr>{r.band === "5g" ? "5 GHz" : "2.4 GHz"}</Ltr></Chip><Ltr>{r.ssid}</Ltr>
                  </li>
                ))}
              </ul>
              <button className="btn btn-primary btn-sm" onClick={takeOver}><Icon name="wifi" className="size-4" />{t("مدیریت Wi‑Fi از این پنل", "Manage Wi-Fi from this panel")}</button>
            </div>
          )}
        </div>
      )}

      {w && (
        <>
          <p className="rounded-md bg-surface-2 px-3 py-2 text-xs text-ink-2">
            {t("اعمال تغییر نام، رمز، امنیت یا کانال حدود ۲۰ ثانیه Wi‑Fi را قطع می‌کند و دستگاه‌ها دوباره وصل می‌شوند.", "Applying a change of name, password, security or channel drops Wi-Fi for about 20 seconds; devices reconnect.")}
          </p>
          <div className="grid gap-5 lg:grid-cols-2">
            {BANDS.map(({ band, label }) => {
              const r = w.radios.find((x) => x.band === band);
              const l = liveOf(band);
              if (!r) {
                return l ? (
                  <div key={band} className="card flex items-center justify-between p-5">
                    <span className="card-title"><Ltr>{label}</Ltr></span>
                    <button className="btn btn-sm" onClick={() => setW({ ...w, radios: [...w.radios, { band, ssid: l.ssid, password: l.password, security: l.security }] })}>
                      <Icon name="plus" className="size-4" />{t("مدیریت این باند", "Manage this band")}</button>
                  </div>
                ) : null;
              }
              const sec = r.security || "wpa2";
              const chans = band === "5g" ? CH5 : CH2;
              return (
                <div key={band} className="card space-y-4 p-5">
                  <div className="flex items-center justify-between">
                    <h2 className="card-title"><Ltr>{label}</Ltr></h2>
                    {l && <span className="flex items-center gap-2 text-xs text-ink-3">
                      <Chip tone={l.up ? "on" : "off"}>{l.up ? t("روشن", "On") : t("خاموش", "Off")}</Chip>
                      <Ltr>{l.interface}</Ltr>
                      {l.up && <span>{t(`${l.clients} دستگاه`, `${l.clients} clients`)}</span>}
                    </span>}
                  </div>
                  <Check label={t("این باند روشن باشد", "Band on")} checked={!r.disabled} onChange={(v) => setRadio(band, { disabled: v ? undefined : true })} />
                  <Field label={t("نام شبکه (SSID)", "Network name (SSID)")}><TextInput value={r.ssid} onChange={(v) => setRadio(band, { ssid: v })} /></Field>
                  <Field label={t("امنیت", "Security")}>
                    <Select value={sec} onChange={(v) => setRadio(band, { security: v as WiFiSecurity, password: v === "open" ? undefined : r.password })} options={SECURITY} />
                  </Field>
                  {sec !== "open" && (
                    <Field label={t("رمز", "Password")} hint={t("۸ تا ۶۳ کاراکتر", "8-63 characters")}>
                      <div className="flex gap-2">
                        <div className="flex-1"><TextInput type={show[band] ? "text" : "password"} value={r.password} onChange={(v) => setRadio(band, { password: v })} /></div>
                        <button className="icon-btn icon-btn-outline" onClick={() => setShow({ ...show, [band]: !show[band] })} title={t("نمایش رمز", "Show password")}><Icon name={show[band] ? "x" : "lock"} className="size-4" /></button>
                      </div>
                    </Field>
                  )}
                  <Field label={t("کانال", "Channel")}>
                    <Select value={String(r.channel || 0)} onChange={(v) => setRadio(band, { channel: Number(v) || undefined })}
                      options={chans.map((c) => ({ value: String(c), label: c === 0 ? t("خودکار", "Automatic") : String(c) }))} />
                  </Field>
                  <Check label={t("نام شبکه مخفی باشد", "Hide the network name")} checked={!!r.hidden} onChange={(v) => setRadio(band, { hidden: v || undefined })} />
                </div>
              );
            })}
          </div>
          <button className="btn btn-sm btn-danger" onClick={() => setW(null)}>
            <Icon name="undo" className="size-4" />{t("واگذاری Wi‑Fi به تنظیمات خود مودم", "Leave Wi-Fi to the modem's own settings")}</button>
        </>
      )}
    </div>
  );
}
