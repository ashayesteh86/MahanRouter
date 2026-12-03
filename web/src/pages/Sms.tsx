import { useState } from "react";
import { api, t } from "../lib";
import { usePoll } from "../store";
import type { SMS, USSDReply } from "../types";
import { ConfirmButton, Empty, Field, Icon, Ltr, PageHead, Spinner, TextInput, useToast } from "../ui";

// GSM 7-bit characters; anything else makes the SMS Unicode (70 chars).
const GSM = "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà^{}\\[~]|€";

function smsParts(text: string): { parts: number; unicode: boolean } {
  if (!text) return { parts: 0, unicode: false };
  const unicode = [...text].some((c) => !GSM.includes(c));
  const len = unicode ? [...text].reduce((n, c) => n + (c.codePointAt(0)! > 0xffff ? 2 : 1), 0) : [...text].reduce((n, c) => n + ("^{}\\[~]|€".includes(c) ? 2 : 1), 0);
  const single = unicode ? 70 : 160, multi = unicode ? 67 : 153;
  return { parts: len <= single ? 1 : Math.ceil(len / multi), unicode };
}

const fmt = (s: string) => { try { return new Date(s).toLocaleString(); } catch { return s; } };

export default function SmsPage() {
  const toast = useToast();
  const [data, reload] = usePoll<{ messages: SMS[]; store: { used: number; total: number } }>("/api/v1/sms", 30000);
  const [to, setTo] = useState("");
  const [text, setText] = useState("");
  const [sending, setSending] = useState(false);
  const [code, setCode] = useState("");
  const [ussdBusy, setUssdBusy] = useState(false);
  const [reply, setReply] = useState<USSDReply | null>(null);
  const [log, setLog] = useState<{ q: string; a: string }[]>([]);
  const p = smsParts(text);

  const send = async () => {
    setSending(true);
    try {
      const r = await api<{ parts: number }>("/api/v1/sms/send", { method: "POST", body: { number: to, text } });
      toast(t(`پیامک فرستاده شد (${r.parts} بخش)`, `SMS sent (${r.parts} part(s))`));
      setText("");
    } catch (e: any) { toast(e.message || String(e), "error"); }
    setSending(false);
  };
  const del = async (ids: number[]) => {
    try { await api("/api/v1/sms/delete", { method: "POST", body: { ids } }); reload(); }
    catch (e: any) { toast(e.message || String(e), "error"); }
  };
  const ussd = async (c: string) => {
    setUssdBusy(true);
    try {
      const r = await api<USSDReply>("/api/v1/ussd", { method: "POST", body: { code: c } });
      setReply(r); setLog((l) => [...l, { q: c, a: r.text }]); setCode("");
    } catch (e: any) { toast(e.message || String(e), "error"); setReply(null); }
    setUssdBusy(false);
  };
  const cancel = async () => {
    try { await api("/api/v1/ussd/cancel", { method: "POST" }); } catch { /* the session may already be over */ }
    setReply(null);
  };

  return (
    <div className="space-y-5">
      <PageHead title={t("پیامک و USSD", "SMS & USSD")} sub={t("پیامک‌های روی سیم‌کارت، ارسال پیامک و کدهای USSD", "Messages on the SIM, sending SMS and USSD codes")}>
        <button className="btn btn-sm" onClick={() => reload()}><Icon name="refresh" className="size-4" />{t("تازه‌سازی", "Refresh")}</button>
      </PageHead>

      <div className="grid gap-5 lg:grid-cols-2">
        <div className="card space-y-4 p-5">
          <h2 className="card-title">USSD</h2>
          <p className="text-xs text-ink-3">{t("مثل *135# برای موجودی du. جواب اپراتور اینجا نشان داده می‌شود.", "e.g. *135# for du balance. The operator's answer shows here.")}</p>
          <div className="flex gap-2">
            <div className="flex-1"><TextInput value={code} placeholder="*135#" onChange={(v) => setCode(v.replace(/[^0-9*#+]/g, ""))} /></div>
            <button className="btn btn-primary btn-sm" disabled={!code || ussdBusy} onClick={() => ussd(code)}>{ussdBusy ? <Spinner className="size-4" /> : <Icon name="play" className="size-4" />}{reply?.need_reply ? t("پاسخ", "Answer") : t("ارسال", "Send")}</button>
          </div>
          {log.length > 0 && (
            <div className="max-h-80 space-y-2 overflow-y-auto">
              {log.map((x, i) => (
                <div key={i} className="space-y-1">
                  <div className="text-xs text-ink-3"><Ltr>{x.q}</Ltr></div>
                  <pre className="whitespace-pre-wrap rounded-md bg-surface-2 p-3 text-sm" dir="auto">{x.a}</pre>
                </div>
              ))}
            </div>
          )}
          {reply?.need_reply && (
            <div className="flex items-center justify-between gap-2 text-xs text-ink-3">
              <span>{t("اپراتور منتظر جواب است: شماره‌ی گزینه را بالا بنویسید و «پاسخ» را بزنید.", "The operator waits for an answer: type the option above and press Answer.")}</span>
              <button className="btn btn-sm" onClick={cancel}><Icon name="x" className="size-4" />{t("پایان", "End")}</button>
            </div>
          )}
        </div>

        <div className="card space-y-4 p-5">
          <h2 className="card-title">{t("ارسال پیامک", "Send SMS")}</h2>
          <Field label={t("شماره", "Number")}><TextInput value={to} placeholder="+9715xxxxxxxx" onChange={(v) => setTo(v.replace(/[^0-9+]/g, ""))} /></Field>
          <Field label={t("متن", "Text")} hint={p.parts ? t(`${p.parts} پیامک${p.unicode ? " (یونیکد)" : ""}`, `${p.parts} SMS${p.unicode ? " (Unicode)" : ""}`) : undefined}>
            <textarea className="input min-h-28 w-full" dir="auto" value={text} onChange={(e) => setText(e.target.value)} />
          </Field>
          <p className="text-xs text-ink-3">{t("ارسال پیامک از اعتبار سیم‌کارت هزینه دارد.", "Sending an SMS is charged to the SIM.")}</p>
          <button className="btn btn-primary btn-sm" disabled={!to || !text || sending || p.parts > 6} onClick={send}>
            {sending ? <Spinner className="size-4" /> : <Icon name="up" className="size-4" />}{t("ارسال", "Send")}</button>
        </div>
      </div>

      <div className="card p-5">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="card-title">{t("پیامک‌های روی سیم‌کارت", "Messages on the SIM")}</h2>
          {data?.store && <span className="text-xs text-ink-3"><Ltr>{data.store.used} / {data.store.total}</Ltr></span>}
        </div>
        {!data ? <div className="text-ink-3"><Spinner /></div> : data.messages.length === 0 ? (
          <Empty icon="message" title={t("پیامکی نیست", "No messages")} />
        ) : (
          <div className="divide-y divide-line">
            {data.messages.map((m) => (
              <div key={m.ids.join(",")} className="flex gap-3 py-3">
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2 text-sm">
                    <Ltr className="font-semibold">{m.from}</Ltr>
                    <span className="text-xs text-ink-3">{fmt(m.time)}</span>
                    {m.unread && <span className="rounded bg-[var(--accent)] px-1.5 text-[11px] text-white">{t("جدید", "new")}</span>}
                    {!m.complete && <span className="text-xs text-ink-3">{t("(بخشی از پیام هنوز نرسیده)", "(part of it has not arrived)")}</span>}
                  </div>
                  <p className="whitespace-pre-wrap text-sm" dir="auto">{m.text}</p>
                </div>
                <ConfirmButton question={t("این پیامک از سیم‌کارت پاک شود؟", "Delete this message from the SIM?")} onConfirm={() => del(m.ids)} className="icon-btn text-talk">
                  <Icon name="trash" className="size-4" />
                </ConfirmButton>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
