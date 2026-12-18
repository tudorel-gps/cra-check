/**
 * Site + product config. `CRA_READY_URL` can be set by packagers; defaults to the public site.
 */
export const SITE_URL = (process.env.CRA_READY_URL || "https://cra.tefitzco.com").replace(/\/$/, "");

export const CHECKLIST: { key: string; title: string; article: string }[] = [
  { key: "scope", title: "Determine CRA scope and product category", article: "Art. 2, Art. 7, Annex III-IV" },
  { key: "risk", title: "Cybersecurity risk assessment, documented", article: "Art. 13(2)-(3)" },
  { key: "tech_doc", title: "Technical documentation", article: "Art. 31, Annex VII" },
  { key: "conformity", title: "Conformity assessment", article: "Art. 32" },
  { key: "doc", title: "EU declaration of conformity + CE marking", article: "Art. 28-30" },
  { key: "support", title: "Support period decided and published", article: "Art. 13(8), Annex II(7)" },
  { key: "cvd", title: "Coordinated vulnerability disclosure policy and contact", article: "Annex I Part II(5)-(6)" },
  { key: "updates", title: "Secure update mechanism and distribution", article: "Annex I Part II(7)-(8)" },
  { key: "user_info", title: "User information and instructions", article: "Art. 13(18), Annex II" },
  { key: "reporting", title: "Article 14 reporting runbook (24h / 72h / final)", article: "Art. 14" },
];
