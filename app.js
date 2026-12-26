/* ==========================================================================
   AegisGuard vCISO — Static Portfolio Prototype
   All state persists in localStorage. No backend, no API keys, no charges.
   ========================================================================== */
(function () {
  'use strict';

  const STORAGE_KEY = 'aegisguard_vciso_state_v1';
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const fmtMoney = n => {
    const v = Number(n);
    return '$' + (Number.isFinite(v) && v > 0 ? Math.round(v) : 0).toLocaleString('en-US');
  };
  const nowIso = () => new Date().toISOString();
  const escapeHtml = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const deepClone = o => JSON.parse(JSON.stringify(o));
  // Own-property lookup only — never reach Object.prototype via attacker-controlled keys.
  const has = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);

  /* ==========================================================================
     SECURITY HARDENING LAYER
     Everything that reaches innerHTML / attributes / URLs is sanitised here.
     ========================================================================== */
  const FORBIDDEN_KEYS = ['__proto__', 'constructor', 'prototype'];
  const SECTION_IDS = ['builder', 'services', 'testimonials'];
  const RICH_TAGS = { SPAN: 1, STRONG: 1, EM: 1, B: 1, I: 1, BR: 1 };
  const RICH_CLASSES = { 'text-gradient': 1, 'text-muted': 1 };
  const AUDIT_TYPES = ['blocked', 'approved', 'rejected', 'rollback', 'info'];
  const ADMIN_TABS = ['leads', 'subscriptions', 'aicp', 'audit'];
  const ROUTES = ['home', 'portal', 'admin'];
  const AI_FIELDS = ['sectionOrder', 'hero.title', 'hero.subtitle', 'hero.ctaPrimary', 'addons[phishing].recommended'];

  // Strip control characters and cap length (payload / storage-DoS control).
  function cleanStr(v, max = 400) {
    if (typeof v === 'string') return v.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').slice(0, max);
    if (typeof v === 'number' && Number.isFinite(v)) return String(v).slice(0, max);
    return '';
  }
  // Accepts a plain string or an {ar,en} pair.
  // Plain-text fields have any markup stripped outright (defence in depth — these
  // are rendered via textContent, so this only keeps stored data clean).
  // Pass keepTags=true for fields that legitimately carry rich markup for sanitizeRich().
  function cleanText(v, max = 400, keepTags = false) {
    const one = s => {
      const c = cleanStr(s, max);
      return keepTags ? c : c.replace(/<\s*\/?\s*[a-zA-Z][^<>]*>/g, '').trim();
    };
    if (v && typeof v === 'object' && !Array.isArray(v)) return { ar: one(v.ar), en: one(v.en) };
    return one(v);
  }
  function num(v, min = 0, max = 10000000) {
    const n = Number(v);
    if (!Number.isFinite(n)) return min;
    return Math.min(max, Math.max(min, n));
  }
  function int(v, min, max) { return Math.floor(num(v, min, max)); }
  // Safe identifier for ids used in attributes, filenames and selectors.
  function safeId(v, max = 48) {
    const s = cleanStr(v, max);
    return /^[A-Za-z0-9_\-. ]{1,48}$/.test(s) ? s : '';
  }
  function isEmail(v) { return typeof v === 'string' && /^[^\s@<>]{1,120}@[^\s@<>]{1,80}\.[A-Za-z]{2,24}$/.test(v); }
  function isHexColor(v) { return typeof v === 'string' && /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/.test(v); }
  // Data minimisation for anything that lands in the audit log.
  function maskPii(v) {
    return cleanStr(v, 300)
      .replace(/[^\s@<>]{1,120}@[^\s@<>]{1,80}\.[A-Za-z]{2,24}/g, m => m[0] + '***@' + m.split('@')[1])
      .replace(/\b(?:\d[ -]?){13,19}\b/g, '****-****-****-****');
  }
  function isIsoDate(v) { return typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v) && !Number.isNaN(Date.parse(v)); }
  function isClock(v) { return typeof v === 'string' && /^([01]\d|2[0-3]):[0-5]\d$/.test(v); }

  // Deep merge that can never be poisoned via __proto__ / constructor / prototype.
  function safeMerge(target, source) {
    if (!source || typeof source !== 'object' || Array.isArray(source)) return target;
    Object.keys(source).forEach(k => {
      if (FORBIDDEN_KEYS.indexOf(k) !== -1) return;
      const v = source[k];
      if (v && typeof v === 'object' && !Array.isArray(v) &&
          target[k] && typeof target[k] === 'object' && !Array.isArray(target[k])) {
        safeMerge(target[k], v);
      } else if (typeof v !== 'function') {
        target[k] = v;
      }
    });
    return target;
  }

  // Allow-list rich-text sanitizer (used for the headline, which may contain <span class="text-gradient">).
  // Uses DOMParser so nothing can execute while being inspected.
  function sanitizeRich(html) {
    try {
      const doc = new DOMParser().parseFromString(cleanStr(html, 4000), 'text/html');
      (function walk(node) {
        Array.from(node.childNodes).forEach(child => {
          if (child.nodeType === 8) { node.removeChild(child); return; }            // drop comments
          if (child.nodeType !== 1) return;                                        // text nodes are fine
          if (!has(RICH_TAGS, child.tagName)) {                                   // unwrap unknown elements
            const text = document.createTextNode(child.textContent);
            node.replaceChild(text, child);
            return;
          }
          Array.from(child.attributes).forEach(attr => {
            const allowed = attr.name === 'class' && child.tagName === 'SPAN' && has(RICH_CLASSES, attr.value);
            if (!allowed) child.removeAttribute(attr.name);
          });
          walk(child);
        });
      })(doc.body);
      return doc.body.innerHTML;
    } catch (e) {
      return cleanStr(html, 4000).replace(/[<>]/g, '');
    }
  }

  function sanitizeHero(h) {
    const src = (h && typeof h === 'object') ? h : {};
    const d = defaultContentModel.hero;
    // Rich pair: sanitise HTML, and fall back per-language if nothing safe survives.
    const richPair = (v, max, fallback) => {
      const p = cleanText(v, max, true);
      if (!p || typeof p !== 'object') return fallback;
      const out = {};
      ['ar', 'en'].forEach(k => {
        const s = sanitizeRich(p[k] || '');
        const visible = s.replace(/<[^>]*>/g, '').replace(/&[a-z#0-9]+;/gi, '').trim();
        out[k] = visible ? s : (fallback && fallback[k]) || '';
      });
      return (out.ar || out.en) ? out : fallback;
    };
    return {
      eyebrow: cleanText(src.eyebrow, 200) || d.eyebrow,
      title: richPair(src.title, 600, d.title),
      subtitle: cleanText(src.subtitle, 800) || d.subtitle,
      ctaPrimary: cleanText(src.ctaPrimary, 60) || d.ctaPrimary,
      ctaSecondary: cleanText(src.ctaSecondary, 60) || d.ctaSecondary
    };
  }

  // Rebuilds a structurally valid, type-safe content model from untrusted input.
  function sanitizeContentModel(raw) {
    const pristine = deepClone(defaultContentModel);
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return pristine;
    const m = safeMerge(deepClone(defaultContentModel), raw);

    m.version = int(m.version, 1, 1000000);
    m.updatedAt = isIsoDate(cleanStr(m.updatedAt, 24)) || typeof m.updatedAt === 'string' ? cleanStr(m.updatedAt, 40) : nowIso();
    m.updatedBy = safeId(m.updatedBy, 40) || 'system';

    const order = Array.isArray(m.sectionOrder) ? m.sectionOrder.map(x => cleanStr(x, 24)).filter(x => SECTION_IDS.indexOf(x) !== -1) : [];
    const deduped = order.filter((x, i) => order.indexOf(x) === i);
    SECTION_IDS.forEach(id => { if (deduped.indexOf(id) === -1) deduped.push(id); });
    m.sectionOrder = deduped.slice(0, 3);

    m.hero = sanitizeHero(m.hero);

    const services = Array.isArray(m.services) ? m.services : [];
    m.services = services.slice(0, 24).map(s => ({
      icon: (s && typeof s === 'object' && ['shield', 'check', 'risk', 'alert'].indexOf(s.icon) !== -1) ? s.icon : 'shield',
      title: cleanText(s && s.title, 120) || { ar: 'خدمة', en: 'Service' },
      desc: cleanText(s && s.desc, 400) || { ar: '', en: '' }
    }));
    if (!m.services.length) m.services = pristine.services;

    const tiers = Array.isArray(m.tiers) ? m.tiers : [];
    m.tiers = tiers.slice(0, 6).map((t, i) => ({
      id: safeId(t && t.id, 32) || 'tier' + i,
      name: cleanStr(t && t.name, 40) || 'Tier ' + (i + 1),
      popular: Boolean(t && t.popular),
      price: num(t && t.price, 0, 1000000),
      desc: cleanText(t && t.desc, 200) || { ar: '', en: '' },
      features: (t && t.features && typeof t.features === 'object')
        ? { ar: (Array.isArray(t.features.ar) ? t.features.ar : []).slice(0, 12).map(f => cleanStr(f, 160)),
            en: (Array.isArray(t.features.en) ? t.features.en : []).slice(0, 12).map(f => cleanStr(f, 160)) }
        : { ar: [], en: [] }
    }));
    if (!m.tiers.length) m.tiers = pristine.tiers;

    const addons = Array.isArray(m.addons) ? m.addons : [];
    m.addons = addons.slice(0, 16).map(a => ({
      id: safeId(a && a.id, 32) || 'addon',
      name: cleanText(a && a.name, 100) || { ar: 'إضافة', en: 'Add-on' },
      desc: cleanText(a && a.desc, 300) || { ar: '', en: '' },
      price: num(a && a.price, 0, 1000000),
      recommended: Boolean(a && a.recommended)
    }));

    const quotes = Array.isArray(m.testimonials) ? m.testimonials : [];
    m.testimonials = quotes.slice(0, 12).map(q => ({
      name: cleanText(q && q.name, 80) || { ar: 'عميل', en: 'Client' },
      role: cleanText(q && q.role, 100) || { ar: '', en: '' },
      quote: cleanText(q && q.quote, 600) || { ar: '', en: '' },
      avatar: isHexColor(q && q.avatar) ? q.avatar : '#0EA5E9'
    }));
    if (!m.testimonials.length) m.testimonials = pristine.testimonials;

    return m;
  }

  function sanitizeStringArray(arr, max, maxLen) {
    if (!Array.isArray(arr)) return [];
    return arr.map(x => safeId(x, maxLen || 32)).filter(Boolean).slice(0, max);
  }

  // Validates and repairs the whole persisted state (defence against tampered localStorage).
  function sanitizeLoadedState(parsed) {
    const base = defaultState();
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return base;
    const s = safeMerge(base, parsed);   // base supplies correct types for anything missing

    s.lang = (s.lang === 'en') ? 'en' : 'ar';
    s.theme = (s.theme === 'light') ? 'light' : 'dark';
    s.route = ROUTES.indexOf(s.route) !== -1 ? s.route : 'home';
    s.adminTab = ADMIN_TABS.indexOf(s.adminTab) !== -1 ? s.adminTab : 'leads';
    s.portalAuth = Boolean(s.portalAuth);

    s.contentModel = sanitizeContentModel(parsed.contentModel);

    s.builder = {
      tier: safeId(s.builder && s.builder.tier, 32) || 'growth',
      billing: (s.builder && s.builder.billing === 'annual') ? 'annual' : 'monthly',
      addons: sanitizeStringArray(s.builder && s.builder.addons, 16)
    };
    if (!s.contentModel.tiers.some(t => t.id === s.builder.tier)) s.builder.tier = s.contentModel.tiers[1] ? s.contentModel.tiers[1].id : s.contentModel.tiers[0].id;
    s.builder.addons = s.builder.addons.filter(a => s.contentModel.addons.some(x => x.id === a));

    const b = (parsed.booking && typeof parsed.booking === 'object') ? parsed.booking : {};
    s.booking = {
      step: [1, 2, 3, 4].indexOf(Number(b.step)) !== -1 ? Number(b.step) : 1,
      company: cleanStr(b.company, 120),
      email: isEmail(b.email) ? b.email : '',
      size: cleanStr(b.size, 24),
      goal: cleanStr(b.goal, 60),
      date: isIsoDate(b.date) ? b.date : '',
      time: isClock(b.time) ? b.time : ''
    };

    s.leads = (Array.isArray(parsed.leads) ? parsed.leads : []).slice(0, 100).map(l => {
      l = (l && typeof l === 'object') ? l : {};
      return {
        id: safeId(l.id, 40) || 'LEAD-0',
        company: cleanStr(l.company, 120),
        email: isEmail(l.email) ? l.email : '',
        size: cleanStr(l.size, 40),
        goal: cleanStr(l.goal, 60),
        tier: cleanStr(l.tier, 40),
        billing: l.billing === 'annual' ? 'annual' : 'monthly',
        addons: Array.isArray(l.addons) ? l.addons.slice(0, 8).map(a => cleanStr(a, 80)) : [],
        total: num(l.total, 0, 10000000),
        date: isIsoDate(l.date) ? l.date : '',
        time: isClock(l.time) ? l.time : '',
        createdAt: cleanStr(l.createdAt, 40),
        status: 'confirmed'
        // NOTE: card data is deliberately never persisted.
      };
    });

    s.invoices = (Array.isArray(parsed.invoices) ? parsed.invoices : []).slice(0, 60).map(i => {
      i = (i && typeof i === 'object') ? i : {};
      return { id: safeId(i.id, 40) || 'INV-0', date: cleanStr(i.date, 24), amount: num(i.amount, 0, 10000000), status: i.status === 'paid' ? 'paid' : 'pending' };
    });

    s.subscriptions = (Array.isArray(parsed.subscriptions) ? parsed.subscriptions : []).slice(0, 60).map(x => {
      x = (x && typeof x === 'object') ? x : {};
      return { client: cleanStr(x.client, 80), tier: cleanStr(x.tier, 40), billing: x.billing === 'annual' ? 'annual' : 'monthly', mrr: num(x.mrr, 0, 10000000), renewal: cleanStr(x.renewal, 24), status: 'active' };
    });

    s.reports = (Array.isArray(parsed.reports) ? parsed.reports : []).slice(0, 30).map(r => {
      r = (r && typeof r === 'object') ? r : {};
      return { id: safeId(r.id, 40) || 'RPT-0', name: cleanText(r.name, 160) || { ar: '', en: '' }, date: cleanStr(r.date, 24), size: cleanStr(r.size, 16) };
    });
    if (!s.reports.length) s.reports = base.reports;

    s.audit = (Array.isArray(parsed.audit) ? parsed.audit : []).slice(0, 300).map(a => {
      a = (a && typeof a === 'object') ? a : {};
      return {
        id: safeId(a.id, 48) || 'AUD-0',
        type: AUDIT_TYPES.indexOf(a.type) !== -1 ? a.type : 'info',
        action: cleanText(a.action, 300) || { ar: '', en: '' },
        detail: cleanStr(a.detail, 300),
        timestamp: cleanStr(a.timestamp, 40)
      };
    });
    if (!s.audit.length) s.audit = base.audit;

    s.versions = (Array.isArray(parsed.versions) ? parsed.versions : []).slice(-50).map((v, i) => {
      v = (v && typeof v === 'object') ? v : {};
      return {
        version: int(v.version, 1, 1000000) || (i + 1),
        timestamp: cleanStr(v.timestamp, 40),
        note: cleanText(v.note, 300) || { ar: '', en: '' },
        model: sanitizeContentModel(v.model)
      };
    });
    if (!s.versions.length) s.versions = base.versions;

    const pp = (parsed.pendingProposal && typeof parsed.pendingProposal === 'object') ? parsed.pendingProposal : null;
    if (pp && ['blocked', 'unknown', 'proposal'].indexOf(pp.kind) !== -1) {
      s.pendingProposal = {
        kind: pp.kind,
        cmd: cleanStr(pp.cmd, 400),
        reason: cleanStr(pp.reason, 60),
        timestamp: cleanStr(pp.timestamp, 40),
        proposal: pp.kind === 'proposal' && pp.proposal && typeof pp.proposal === 'object' ? {
          model: sanitizeContentModel(pp.proposal.model),
          note: cleanText(pp.proposal.note, 300) || { ar: '', en: '' },
          summary: cleanText(pp.proposal.summary, 600) || { ar: '', en: '' },
          field: (AI_FIELDS.indexOf(pp.proposal.field) !== -1) ? pp.proposal.field : 'sectionOrder'
        } : null
      };
      if (s.pendingProposal.kind === 'proposal' && !s.pendingProposal.proposal) s.pendingProposal = null;
    } else {
      s.pendingProposal = null;
    }

    s.portalProfile = (function () {
      const p = (parsed.portalProfile && typeof parsed.portalProfile === 'object') ? parsed.portalProfile : {};
      return {
        company: cleanText(p.company, 120) || base.portalProfile.company,
        email: isEmail(p.email) ? p.email : base.portalProfile.email,
        tier: safeId(p.tier, 32) || base.portalProfile.tier,
        billing: p.billing === 'annual' ? 'annual' : 'monthly',
        addons: sanitizeStringArray(p.addons, 16),
        mrr: num(p.mrr, 0, 10000000),
        renewal: cleanStr(p.renewal, 24)
      };
    })();

    // Return an explicit, closed object: any unknown/extra key from storage is dropped.
    return {
      lang: s.lang,
      theme: s.theme,
      portalAuth: s.portalAuth,
      contentModel: s.contentModel,
      versions: s.versions,
      builder: s.builder,
      booking: s.booking,
      leads: s.leads,
      portalProfile: s.portalProfile,
      invoices: s.invoices,
      subscriptions: s.subscriptions,
      reports: s.reports,
      audit: s.audit,
      pendingProposal: s.pendingProposal,
      route: s.route,
      adminTab: s.adminTab
    };
  }

  /* --------------------------------------------------------------------------
     1) VERSIONED CONTENT MODEL (single source of truth for the public site)
     -------------------------------------------------------------------------- */
  const defaultContentModel = {
    version: 1,
    updatedAt: nowIso(),
    updatedBy: 'system',
    sectionOrder: ['builder', 'services', 'testimonials'],
    hero: {
      eyebrow: { ar: 'شريكك الأمني للشركات المتوسطة', en: 'Your Security Partner for Mid-Market' },
      title: {
        ar: 'أمن سيبراني بمستوى المؤسسات. <span class="text-gradient">بعقلية مرنة.</span>',
        en: 'Enterprise-Grade Cybersecurity. <span class="text-gradient">Built to Stay Agile.</span>'
      },
      subtitle: {
        ar: 'خدمة vCISO (رئيس أمن معلومات افتراضي) تمنحك استراتيجية أمنية، وامتثالاً لمعايير SOC 2 و ISO 27001، وإدارة مخاطر واستجابة للحوادث — دون تكلفة تعيين تنفيذي بدوام كامل.',
        en: 'A fractional vCISO delivers security strategy, SOC 2 & ISO 27001 readiness, risk management and incident response — without the cost of a full-time executive.'
      },
      ctaPrimary: { ar: 'احجز جلسة تقييم', en: 'Book an Assessment' },
      ctaSecondary: { ar: 'صمّم باقتك', en: 'Build Your Plan' }
    },
    services: [
      { icon: 'shield', title: { ar: 'استراتيجية vCISO', en: 'vCISO Strategy' }, desc: { ar: 'خارطة طريق أمنية متوافقة مع أهداف النمو ومجلس الإدارة، مع مؤشرات أداء واضحة.', en: 'A board-ready security roadmap aligned to growth objectives with measurable KPIs.' } },
      { icon: 'check', title: { ar: 'الامتثال والشهادات', en: 'Compliance Readiness' }, desc: { ar: 'جاهزية SOC 2 و ISO 27001 و NIST و GDPR من تحليل الفجوات حتى التدقيق.', en: 'SOC 2, ISO 27001, NIST and GDPR readiness from gap analysis through audit.' } },
      { icon: 'risk', title: { ar: 'إدارة المخاطر', en: 'Risk Management' }, desc: { ar: 'تقييم مخاطر مستمر، سجل أصول، وضوابط عملية تحمي البيانات والسمعة.', en: 'Continuous risk assessments, asset inventory and pragmatic controls protecting data.' } },
      { icon: 'alert', title: { ar: 'الاستجابة للحوادث', en: 'Incident Response' }, desc: { ar: 'خطط استجابة مُختبرة، تمارين طاولة، ودعم عند وقوع حادث أمني.', en: 'Tested playbooks, tabletop exercises and hands-on support when incidents strike.' } }
    ],
    tiers: [
      {
        id: 'starter', name: 'Starter', popular: false, price: 2500,
        desc: { ar: 'للشركات التي تبدأ برنامجها الأمني', en: 'For teams launching their security program' },
        features: {
          ar: ['تقييم مخاطر أولي + خارطة طريق', 'مراجعة أمنية شهرية', 'دعم الامتثال الأساسي', 'تقارير تنفيذية ربع سنوية'],
          en: ['Initial risk assessment + roadmap', 'Monthly security review', 'Core compliance guidance', 'Quarterly executive reporting']
        }
      },
      {
        id: 'growth', name: 'Growth', popular: true, price: 4500,
        desc: { ar: 'للشركات التي تستعد للامتثال والنمو', en: 'For companies preparing for audit and scale' },
        features: {
          ar: ['كل مزايا Starter', 'جاهزية SOC 2 / ISO 27001', 'ورش عمل لفرق الهندسة', 'مراجعة ضوابط شهرية + خطة معالجة', 'اجتماعات مجلس الإدارة'],
          en: ['Everything in Starter', 'SOC 2 / ISO 27001 readiness', 'Engineering workshops', 'Monthly controls review + remediation', 'Board-level briefings']
        }
      },
      {
        id: 'enterprise', name: 'Enterprise', popular: false, price: 8200,
        desc: { ar: 'لتغطية متعددة الكيانات والمتطلبات التنظيمية', en: 'For multi-entity & regulated environments' },
        features: {
          ar: ['كل مزايا Growth', 'إشراف أمني على عدة كيانات', 'إدارة الموردين والطرف الثالث', 'استجابة للحوادث بأولوية عالية', 'تقارير مخصصة وتدقيق مستمر'],
          en: ['Everything in Growth', 'Multi-entity security oversight', 'Third-party vendor management', 'Priority incident response', 'Custom reporting & continuous audit']
        }
      }
    ],
    addons: [
      { id: 'pentest', name: { ar: 'اختبار اختراق سنوي', en: 'Annual Penetration Test' }, desc: { ar: 'فحص تطبيقات وبنية تحتية بواسطة خبراء أخلاقيين.', en: 'Ethical hacking assessment of apps and infrastructure.' }, price: 1800, recommended: false },
      { id: 'phishing', name: { ar: 'محاكاة التصيد والتدريب', en: 'Phishing Simulation & Training' }, desc: { ar: 'حملات تصيد شهرية + تدريب تفاعلي للموظفين.', en: 'Monthly simulations + interactive employee training.' }, price: 750, recommended: true },
      { id: 'ir-retainer', name: { ar: 'احتياطي الاستجابة للحوادث 24/7', en: '24/7 Incident Response Retainer' }, desc: { ar: 'خط ساخن واستجابة مضمونة خلال 60 دقيقة.', en: 'Dedicated hotline with 60-minute response SLA.' }, price: 2200, recommended: false },
      { id: 'board', name: { ar: 'تقارير مجلس الإدارة', en: 'Board Reporting Package' }, desc: { ar: 'ملخصات مخاطر وامتثال جاهزة لاجتماعات المجلس.', en: 'Board-ready risk and compliance briefings.' }, price: 900, recommended: false }
    ],
    testimonials: [
      { name: { ar: 'منى العتيبي', en: 'Mona Al-Otaibi' }, role: { ar: 'مديرة التقنية، منصة مدار', en: 'CTO, Madar Platform' }, avatar: '#0EA5E9', quote: { ar: 'خلال 5 أشهر انتقلنا من فوضى الضوابط إلى جاهزية SOC 2 كاملة. وجود vCISO غيّر طريقة اتخاذ القرار في الإدارة.', en: 'In five months we went from ad-hoc controls to full SOC 2 readiness. Having a vCISO transformed executive decision-making.' } },
      { name: { ar: 'خالد المنصور', en: 'Khalid Al-Mansour' }, role: { ar: 'الرئيس التنفيذي، مجموعة نماء', en: 'CEO, Namaa Group' }, avatar: '#10B981', quote: { ar: 'مرونة الباقة ومعرفة الفريق بالواقع التشغيلي ميزتهم عن الاستشارات التقليدية. حصلنا على شهادة ISO 27001 في الموعد.', en: 'The flexible engagement and practical operational focus set them apart. We achieved ISO 27001 on schedule.' } },
      { name: { ar: 'سارة الحمادي', en: 'Sara Al-Hamadi' }, role: { ar: 'مديرة المخاطر، بنك رقمي', en: 'Head of Risk, Digital Bank' }, avatar: '#8B5CF6', quote: { ar: 'تقرير المخاطر الشهري يمنح مجلسنا صورة واضحة، واستجابتهم لحوادث الطرف الثالث كانت احترافية وسريعة.', en: 'Their monthly risk reporting gives our board clarity, and their third-party incident response was fast and professional.' } }
    ]
  };

  /* --------------------------------------------------------------------------
     2) UI TRANSLATIONS (static labels)
     -------------------------------------------------------------------------- */
  const I18N = {
    ar: {
      demoBadge: 'وضع العرض — نموذج تفاعلي للمعرض (بيانات محلية فقط)',
      'nav.home': 'الرئيسية', 'nav.services': 'الخدمات', 'nav.builder': 'صمّم باقتك', 'nav.portal': 'بوابة العميل', 'nav.admin': 'لوحة الإدارة', 'nav.book': 'احجز جلسة تقييم',
      'hero.panelTitle': 'لوحة الوضع الأمني', 'hero.live': 'مباشر', 'hero.scoreLabel': 'درجة الأمان', 'hero.metric1': 'ضوابط مطبقة', 'hero.metric2': 'ثغرات حرجة', 'hero.metric3': 'جاهزية SOC 2', 'hero.alert': 'لا توجد حوادث مفتوحة — آخر فحص: اليوم 09:00 ص',
      'trust.label': 'نساعدك على تحقيق الامتثال لمعايير عالمية',
      'sec.services': 'الخدمات', 'sec.builder': 'صمّم باقتك', 'sec.testimonials': 'آراء العملاء',
      'ticker.1': 'جاهزية SOC 2 — 92%', 'ticker.2': 'صفر حوادث مفتوحة', 'ticker.3': 'جاهزية ISO 27001 — 78%', 'ticker.4': 'استجابة للحوادث 24/7', 'ticker.5': 'vCISO للشركات المتوسطة',
      'services.eyebrow': 'ماذا نقدّم', 'services.title': 'خدمات أمنية تقود النمو بثقة', 'services.lead': 'نغطي رحلة أمنك من الاستراتيجية إلى الامتثال والاستجابة، بفريق يفهم واقع الشركات المتوسطة.',
      'builder.eyebrow': 'صمّم باقتك', 'builder.title': 'ابنِ تغطيتك الأمنية في دقائق', 'builder.lead': 'اختر الباقة المناسبة، حدّد دورة الفوترة، وأضف الخدمات التي تحتاجها. السعر يتحدث فوراً بشفافية كاملة.',
      'builder.billingTitle': 'دورة الفوترة', 'builder.monthly': 'شهري', 'builder.annual': 'سنوي', 'builder.save': 'وفّر 20%',
      'builder.tierTitle': 'اختر الباقة', 'builder.tierHint': 'جميع الباقات تشمل مدير نجاح أمني مخصص',
      'builder.addonsTitle': 'إضافات اختيارية', 'builder.addonsHint': 'عزّز باقتك بخدمات متخصصة عند الحاجة',
      'builder.summaryEyebrow': 'ملخص الباقة', 'builder.basePrice': 'السعر الأساسي', 'builder.discount': 'خصم سنوي (20%)', 'builder.total': 'الإجمالي',
      'builder.bookCta': 'احجز جلسة تقييم', 'builder.trust1': 'بدون التزام طويل الأمد', 'builder.trust2': 'جلسة تقييم أولية مجانية',
      'testimonials.eyebrow': 'آراء العملاء', 'testimonials.title': 'شركات تثق بـ AegisGuard', 'testimonials.lead': 'نتائج حقيقية من فرق بنَت برنامجاً أمنياً ناضجاً بدون تعقيد.',
      'ctaBand.title': 'جاهز تبني برنامجاً أمنياً يطمئن عملاءك؟', 'ctaBand.text': 'ابدأ بجلسة تقييم مجانية مدتها 30 دقيقة مع خبير vCISO.', 'ctaBand.btn': 'احجز جلستك الآن',
      'footer.tagline': 'أمن سيبراني استراتيجي للشركات المتوسطة. نبني الثقة، ونمكّن النمو.', 'footer.company': 'الشركة', 'footer.platform': 'المنصة', 'footer.testimonials': 'آراء العملاء', 'footer.legal': 'قانوني', 'footer.note': 'نموذج عرض تعليمي — لا يقدم استشارات قانونية حقيقية.', 'footer.rights': 'نموذج معرض أعمال تفاعلي.', 'footer.demoNote': 'جميع البيانات محلية (localStorage) — لا يوجد خادم.',
      'portal.eyebrow': 'بوابة العميل', 'portal.title': 'مساحتك الأمنية في مكان واحد', 'portal.lead': 'تابع اشتراكك، مواعيدك، جاهزية الامتثال والتقارير.', 'portal.logout': 'تسجيل الخروج',
      'portal.loginTitle': 'تسجيل دخول تجريبي', 'portal.loginDesc': 'هذه بوابة عرض. سجّل الدخول بحساب تجريبي جاهز لاستكشاف التجربة كاملة.', 'portal.account': 'الحساب', 'portal.company': 'الشركة', 'portal.demoCompany': 'شركة الأفق التقنية', 'portal.loginBtn': 'دخول بحساب تجريبي', 'portal.loginNote': 'لا توجد مصادقة حقيقية — بيانات محلية فقط.',
      'portal.kpi.plan': 'الباقة الحالية', 'portal.kpi.status': 'حالة الاشتراك', 'portal.kpi.next': 'الموعد القادم', 'portal.kpi.score': 'درجة الوضع الأمني', 'portal.active': 'نشط', 'portal.confirmed': 'مؤكد',
      'portal.compliance.title': 'جاهزية الامتثال', 'portal.compliance.hint': 'تقدير تجريبي', 'portal.compliance.soc2': 'جمع الأدلة قيد التنفيذ — مراجعة نهائية خلال 3 أسابيع', 'portal.compliance.iso': 'تحليل الفجوات مكتمل — جاري تطبيق الضوابط', 'portal.compliance.nist': 'نضج جيد — يُنصح بتحسين الاستجابة للحوادث',
      'portal.nextCall.title': 'الاستشارة القادمة', 'portal.nextCall.empty': 'لا يوجد موعد محجوز بعد.', 'portal.nextCall.book': 'احجز جلسة الآن', 'portal.nextCall.type': 'النوع', 'portal.nextCall.date': 'التاريخ', 'portal.nextCall.time': 'الوقت', 'portal.nextCall.status': 'الحالة',
      'portal.plan.title': 'ملخص الاشتراك', 'portal.plan.tier': 'الباقة', 'portal.plan.billing': 'الفوترة', 'portal.plan.addons': 'الإضافات', 'portal.plan.total': 'الإجمالي',
      'portal.reports.title': 'التقارير الأمنية', 'portal.reports.preview': 'معاينة التقرير', 'portal.reports.previewBtn': 'معاينة', 'portal.reports.downloadBtn': 'تنزيل',
      'portal.invoices.title': 'الفواتير', 'portal.invoices.id': 'رقم الفاتورة', 'portal.invoices.date': 'التاريخ', 'portal.invoices.amount': 'المبلغ', 'portal.invoices.status': 'الحالة',
      'admin.eyebrow': 'مساحة العمل الداخلية', 'admin.title': 'لوحة الإدارة والتحكم بالمحتوى', 'admin.lead': 'إدارة العملاء، الاشتراكات، والتحكم بمحتوى الموقع عبر طبقة ذكاء اصطناعي محكومة.', 'admin.reset': 'إعادة ضبط بيانات العرض',
      'admin.kpi.leads': 'العملاء المحتملون', 'admin.kpi.mrr': 'الإيراد الشهري (MRR)', 'admin.kpi.active': 'اشتراكات نشطة', 'admin.kpi.churn': 'مخاطر تسرب (Churn)',
      'admin.tab.leads': 'العملاء والحجوزات', 'admin.tab.subs': 'الاشتراكات والإيرادات', 'admin.tab.aicp': 'مركز التحكم بالذكاء الاصطناعي', 'admin.tab.audit': 'سجل التدقيق والإصدارات',
      'admin.leads.title': 'العملاء المحتملون والحجوزات', 'admin.leads.desc': 'تُضاف السجلات تلقائياً عند إتمام نموذج الحجز.', 'admin.leads.company': 'الشركة', 'admin.leads.contact': 'جهة الاتصال', 'admin.leads.goal': 'الهدف', 'admin.leads.plan': 'الباقة', 'admin.leads.slot': 'موعد الاستشارة', 'admin.leads.status': 'الحالة', 'admin.leads.empty': 'لا توجد حجوزات بعد. جرّب إتمام تدفق الحجز من الصفحة الرئيسية.',
      'admin.subs.title': 'الاشتراكات والإيرادات (محاكاة)', 'admin.subs.desc': 'بيانات تجريبية للعرض فقط.', 'admin.subs.client': 'العميل', 'admin.subs.tier': 'الباقة', 'admin.subs.billing': 'الفوترة', 'admin.subs.mrr': 'MRR', 'admin.subs.renewal': 'التجديد القادم', 'admin.subs.status': 'الحالة',
      'admin.aicp.badge': 'Agentic AI', 'admin.aicp.title': 'مركز التحكم بالمحتوى (Control Plane)', 'admin.aicp.desc': 'طبقة داخلية فقط. تترجم أوامرك إلى تغييرات على نموذج المحتوى (JSON) مع معاينة فرق، موافقة بشرية، وإمكانية تراجع فوري. هذا ليس شات بوت عاماً.',
      'admin.aicp.guardrail': 'حواجز أمان مفعّلة: يُمنع تعديل الأسعار/الفوترة/Stripe أو الوصول لبيانات العملاء الشخصية (PII). أقل صلاحية ممكنة.',
      'admin.aicp.suggested': 'أوامر مقترحة (انقر للتجربة):', 'admin.aicp.label': 'أمر باللغة الطبيعية', 'admin.aicp.run': 'تنفيذ',
      'admin.aicp.diffTitle': 'معاينة الفرق (قبل / بعد)', 'admin.aicp.diffBadge': 'يتطلب موافقة بشرية', 'admin.aicp.before': 'قبل', 'admin.aicp.after': 'بعد', 'admin.aicp.approve': 'موافقة ونشر', 'admin.aicp.reject': 'رفض', 'admin.aicp.blockedTitle': 'تم حظر الإجراء بواسطة سياسة الأمان',
      'admin.aicp.versionsTitle': 'إصدارات المحتوى', 'admin.aicp.rollback': 'تراجع', 'admin.aicp.current': 'الحالي',
      'admin.audit.title': 'سجل التدقيق', 'admin.audit.desc': 'كل طلب AI، حظر، موافقة، رفض، وتراجع — مسجّل زمنياً.', 'admin.audit.filterAll': 'الكل', 'admin.audit.filterBlocked': 'محظور', 'admin.audit.filterApproved': 'منشور', 'admin.audit.filterRejected': 'مرفوض', 'admin.audit.filterRollback': 'تراجع', 'admin.audit.filterInfo': 'معلومات', 'admin.audit.empty': 'لا توجد سجلات بعد.',
      'booking.eyebrow': 'جلسة تقييم vCISO', 'booking.title': 'احجز جلسة التقييم', 'booking.step1': 'بيانات الشركة', 'booking.step2': 'اختر الموعد', 'booking.step3': 'الدفع التجريبي',
      'booking.company': 'اسم الشركة *', 'booking.email': 'البريد الإلكتروني للعمل *', 'booking.size': 'حجم الشركة *', 'booking.goal': 'الهدف الأساسي / معيار الامتثال *',
      'booking.size1': '50–150 موظف', 'booking.size2': '150–500 موظف', 'booking.size3': '500–1000 موظف', 'booking.size4': 'أكثر من 1000 موظف',
      'booking.cancel': 'إلغاء', 'booking.next': 'التالي: اختر الموعد', 'booking.back': 'رجوع', 'booking.nextPay': 'التالي: الدفع التجريبي', 'booking.chooseTime': 'اختر الوقت المتاح',
      'booking.demoPayTitle': 'محاكاة آمنة للدفع — بدون أي رسوم حقيقية', 'booking.demoPayDesc': 'لا يتم إجراء أي اتصال بـ Stripe أو أي بوابة دفع. أدخل بيانات وهمية لاستكمال تجربة الحجز.',
      'booking.cardName': 'اسم حامل البطاقة *', 'booking.cardNumber': 'رقم البطاقة *', 'booking.expiry': 'تاريخ الانتهاء *', 'booking.cvc': 'CVC *',
      'booking.billingSummary': 'ملخص الفاتورة', 'booking.assessmentLine': 'جلسة التقييم الأولية (مجانية)', 'booking.dueToday': 'المستحق اليوم (تجريبي)', 'booking.checkoutNote': 'جلسة التقييم مجانية — يتم حفظ سجل المحاكاة فقط.', 'booking.confirmDemo': 'تأكيد الحجز (محاكاة)',
      'booking.receiptTitle': 'تم تأكيد حجزك بنجاح!', 'booking.receiptDesc': 'تم حفظ بياناتك محلياً وإضافتها إلى بوابة العميل ولوحة الإدارة.', 'booking.goPortal': 'عرض بوابة العميل', 'booking.close': 'إغلاق',
      'common.monthly': 'شهرياً', 'common.annual': 'سنوياً', 'common.none': 'لا يوجد', 'common.today': 'اليوم', 'common.paid': 'مدفوع', 'common.confirmed': 'مؤكد',
      'toast.reset': 'تمت إعادة ضبط جميع بيانات العرض والنسخة الأصلية.', 'toast.published': 'تمت الموافقة والنشر بنجاح.',
      'toast.approved': 'تمت الموافقة والنشر — تحدّث الصفحة الرئيسية الآن.', 'toast.rejected': 'تم رفض التغيير دون تعديل المحتوى.', 'toast.rolledBack': 'تمت الاستعادة بنجاح.',
      'toast.bookingSaved': 'تم حفظ الحجز في بوابة العميل ولوحة الإدارة.', 'toast.login': 'تم تسجيل الدخول بحساب العرض التجريبي.', 'toast.logout': 'تم تسجيل الخروج.'
    },
    en: {
      demoBadge: 'Demo Mode — Interactive Portfolio Prototype (Local Data Only)',
      'nav.home': 'Home', 'nav.services': 'Services', 'nav.builder': 'Build Your Plan', 'nav.portal': 'Client Portal', 'nav.admin': 'Admin Console', 'nav.book': 'Book an Assessment',
      'hero.panelTitle': 'Security Posture', 'hero.live': 'Live', 'hero.scoreLabel': 'Security Score', 'hero.metric1': 'Controls Applied', 'hero.metric2': 'Critical Vulns', 'hero.metric3': 'SOC 2 Readiness', 'hero.alert': 'No open incidents — last scan: today 09:00 AM',
      'trust.label': 'Helping you achieve globally recognized compliance',
      'sec.services': 'SERVICES', 'sec.builder': 'BUILDER', 'sec.testimonials': 'TESTIMONIALS',
      'ticker.1': 'SOC 2 READY — 92%', 'ticker.2': 'ZERO OPEN INCIDENTS', 'ticker.3': 'ISO 27001 READY — 78%', 'ticker.4': '24/7 INCIDENT RESPONSE', 'ticker.5': 'FRACTIONAL vCISO FOR MID-MARKET',
      'services.eyebrow': 'What We Deliver', 'services.title': 'Security Services That Power Confident Growth', 'services.lead': 'From strategy to compliance and response, with a team that understands mid-market realities.',
      'builder.eyebrow': 'Coverage Builder', 'builder.title': 'Build Your Security Coverage in Minutes', 'builder.lead': 'Pick a tier, choose billing, and add the services you need. Pricing updates live with full transparency.',
      'builder.billingTitle': 'Billing Cycle', 'builder.monthly': 'Monthly', 'builder.annual': 'Annual', 'builder.save': 'Save 20%',
      'builder.tierTitle': 'Choose Your Tier', 'builder.tierHint': 'All tiers include a dedicated security success manager',
      'builder.addonsTitle': 'Optional Add-ons', 'builder.addonsHint': 'Extend your coverage with specialized services',
      'builder.summaryEyebrow': 'Plan Summary', 'builder.basePrice': 'Base Price', 'builder.discount': 'Annual Discount (20%)', 'builder.total': 'Total',
      'builder.bookCta': 'Book an Assessment', 'builder.trust1': 'No long-term lock-in', 'builder.trust2': 'Free initial assessment call',
      'testimonials.eyebrow': 'Client Testimonials', 'testimonials.title': 'Companies That Trust AegisGuard', 'testimonials.lead': 'Real outcomes from teams that built a mature security program without the complexity.',
      'ctaBand.title': 'Ready to build a security program your customers trust?', 'ctaBand.text': 'Start with a free 30-minute assessment with a vCISO expert.', 'ctaBand.btn': 'Book Your Call',
      'footer.tagline': 'Strategic cybersecurity for mid-market companies. Building trust, enabling growth.', 'footer.company': 'Company', 'footer.platform': 'Platform', 'footer.testimonials': 'Testimonials', 'footer.legal': 'Legal', 'footer.note': 'Educational portfolio demo — no real consulting services.', 'footer.rights': 'Interactive portfolio prototype.', 'footer.demoNote': 'All data stored locally (localStorage) — no server.',
      'portal.eyebrow': 'Client Portal', 'portal.title': 'Your Security Workspace', 'portal.lead': 'Track your subscription, calls, compliance readiness and reports.', 'portal.logout': 'Sign Out',
      'portal.loginTitle': 'Demo Sign-In', 'portal.loginDesc': 'This is a demo portal. Sign in with the pre-filled demo account to explore the full experience.', 'portal.account': 'Account', 'portal.company': 'Company', 'portal.demoCompany': 'Alofuq Tech Co.', 'portal.loginBtn': 'One-Click Demo Login', 'portal.loginNote': 'No real authentication — local data only.',
      'portal.kpi.plan': 'Current Plan', 'portal.kpi.status': 'Subscription', 'portal.kpi.next': 'Next Call', 'portal.kpi.score': 'Security Score', 'portal.active': 'Active', 'portal.confirmed': 'Confirmed',
      'portal.compliance.title': 'Compliance Readiness', 'portal.compliance.hint': 'Demo estimate', 'portal.compliance.soc2': 'Evidence collection in progress — final review in 3 weeks', 'portal.compliance.iso': 'Gap analysis complete — implementing controls', 'portal.compliance.nist': 'Strong maturity — incident response improvement recommended',
      'portal.nextCall.title': 'Upcoming Consultation', 'portal.nextCall.empty': 'No consultation booked yet.', 'portal.nextCall.book': 'Book a call now', 'portal.nextCall.type': 'Type', 'portal.nextCall.date': 'Date', 'portal.nextCall.time': 'Time', 'portal.nextCall.status': 'Status',
      'portal.plan.title': 'Subscription Summary', 'portal.plan.tier': 'Tier', 'portal.plan.billing': 'Billing', 'portal.plan.addons': 'Add-ons', 'portal.plan.total': 'Total',
      'portal.reports.title': 'Security Reports', 'portal.reports.preview': 'Report Preview', 'portal.reports.previewBtn': 'Preview', 'portal.reports.downloadBtn': 'Download',
      'portal.invoices.title': 'Invoices', 'portal.invoices.id': 'Invoice ID', 'portal.invoices.date': 'Date', 'portal.invoices.amount': 'Amount', 'portal.invoices.status': 'Status',
      'admin.eyebrow': 'Internal Workspace', 'admin.title': 'Admin & Content Control Plane', 'admin.lead': 'Manage leads, subscriptions and website content through a governed agentic AI layer.', 'admin.reset': 'Reset Demo Data',
      'admin.kpi.leads': 'Leads', 'admin.kpi.mrr': 'Monthly Revenue (MRR)', 'admin.kpi.active': 'Active Subscriptions', 'admin.kpi.churn': 'Churn Risk',
      'admin.tab.leads': 'Leads & Bookings', 'admin.tab.subs': 'Subscriptions & Revenue', 'admin.tab.aicp': 'Agentic AI Control Plane', 'admin.tab.audit': 'Audit Log & Versions',
      'admin.leads.title': 'Leads & Bookings', 'admin.leads.desc': 'Records appear automatically after completing the booking flow.', 'admin.leads.company': 'Company', 'admin.leads.contact': 'Contact', 'admin.leads.goal': 'Goal', 'admin.leads.plan': 'Plan', 'admin.leads.slot': 'Call Slot', 'admin.leads.status': 'Status', 'admin.leads.empty': 'No bookings yet. Try the booking flow from the public site.',
      'admin.subs.title': 'Subscriptions & Revenue (Simulated)', 'admin.subs.desc': 'Demo data for portfolio purposes only.', 'admin.subs.client': 'Client', 'admin.subs.tier': 'Tier', 'admin.subs.billing': 'Billing', 'admin.subs.mrr': 'MRR', 'admin.subs.renewal': 'Next Renewal', 'admin.subs.status': 'Status',
      'admin.aicp.badge': 'Agentic AI', 'admin.aicp.title': 'Content Control Plane', 'admin.aicp.desc': 'Internal-only layer. Translates natural-language commands into versioned contentModel JSON edits with diff preview, human approval and instant rollback. Not a public chatbot.',
      'admin.aicp.guardrail': 'Guardrails active: pricing math, tier prices, Stripe/billing config and client PII access are blocked. Least-privilege enforcement.',
      'admin.aicp.suggested': 'Suggested commands (click to try):', 'admin.aicp.label': 'Natural-language command', 'admin.aicp.run': 'Run',
      'admin.aicp.diffTitle': 'Diff Preview (Before / After)', 'admin.aicp.diffBadge': 'Human approval required', 'admin.aicp.before': 'Before', 'admin.aicp.after': 'After', 'admin.aicp.approve': 'Approve & Publish', 'admin.aicp.reject': 'Reject', 'admin.aicp.blockedTitle': 'Action Blocked by Security Policy',
      'admin.aicp.versionsTitle': 'Content Versions', 'admin.aicp.rollback': 'Rollback', 'admin.aicp.current': 'Current',
      'admin.audit.title': 'Audit Log', 'admin.audit.desc': 'Every AI request, block, approval, rejection and rollback is recorded.', 'admin.audit.filterAll': 'All', 'admin.audit.filterBlocked': 'Blocked', 'admin.audit.filterApproved': 'Published', 'admin.audit.filterRejected': 'Rejected', 'admin.audit.filterRollback': 'Rollback', 'admin.audit.filterInfo': 'Info', 'admin.audit.empty': 'No audit entries yet.',
      'booking.eyebrow': 'vCISO Assessment', 'booking.title': 'Book Your Assessment', 'booking.step1': 'Company Details', 'booking.step2': 'Pick a Slot', 'booking.step3': 'Demo Checkout',
      'booking.company': 'Company Name *', 'booking.email': 'Work Email *', 'booking.size': 'Company Size *', 'booking.goal': 'Primary Goal / Compliance Target *',
      'booking.size1': '50–150 employees', 'booking.size2': '150–500 employees', 'booking.size3': '500–1000 employees', 'booking.size4': '1000+ employees',
      'booking.cancel': 'Cancel', 'booking.next': 'Next: Choose Slot', 'booking.back': 'Back', 'booking.nextPay': 'Next: Demo Checkout', 'booking.chooseTime': 'Available times',
      'booking.demoPayTitle': 'Safe Payment Simulation — No Real Charges', 'booking.demoPayDesc': 'No Stripe or payment gateway calls are made. Enter any dummy details to complete the demo booking.',
      'booking.cardName': 'Cardholder Name *', 'booking.cardNumber': 'Card Number *', 'booking.expiry': 'Expiry *', 'booking.cvc': 'CVC *',
      'booking.billingSummary': 'Billing Summary', 'booking.assessmentLine': 'Initial assessment session (free)', 'booking.dueToday': 'Due Today (Demo)', 'booking.checkoutNote': 'Assessment is free — only a simulated record is saved.', 'booking.confirmDemo': 'Confirm Booking (Demo)',
      'booking.receiptTitle': 'Booking Confirmed!', 'booking.receiptDesc': 'Your details were saved locally and added to the Client Portal and Admin Dashboard.', 'booking.goPortal': 'Open Client Portal', 'booking.close': 'Close',
      'common.monthly': 'monthly', 'common.annual': 'annual', 'common.none': 'None', 'common.today': 'Today', 'common.paid': 'Paid', 'common.confirmed': 'Confirmed',
      'toast.reset': 'All demo data and content versions have been reset.', 'toast.published': 'Published successfully.',
      'toast.approved': 'Approved & published — the live site is updated.', 'toast.rejected': 'Change rejected; content unchanged.', 'toast.rolledBack': 'Previous version restored.',
      'toast.bookingSaved': 'Booking saved to Client Portal and Admin Dashboard.', 'toast.login': 'Signed in with the demo account.', 'toast.logout': 'Signed out.'
    }
  };

  /* --------------------------------------------------------------------------
     3) STATE & LOCALSTORAGE
     -------------------------------------------------------------------------- */
  function defaultState() {
    return {
      lang: 'ar',
      theme: 'dark',
      portalAuth: false,
      contentModel: deepClone(defaultContentModel),
      versions: [{
        version: 1,
        timestamp: nowIso(),
        note: { ar: 'الإصدار الأولي للنموذج', en: 'Initial content model' },
        model: deepClone(defaultContentModel)
      }],
      builder: { tier: 'growth', billing: 'monthly', addons: ['phishing'] },
      booking: { step: 1, company: '', email: '', size: '150-500', goal: 'SOC 2', date: '', time: '' },
      leads: [],
      portalProfile: {
        company: { ar: 'شركة الأفق التقنية', en: 'Alofuq Tech Co.' },
        email: 'demo@alofuq.sa',
        tier: 'growth',
        billing: 'monthly',
        addons: ['phishing', 'board'],
        mrr: 5400,
        renewal: '2027-01-15'
      },
      invoices: [
        { id: 'INV-2026-1104', date: '2026-11-01', amount: 5400, status: 'paid' },
        { id: 'INV-2026-1003', date: '2026-10-01', amount: 5400, status: 'paid' },
        { id: 'INV-2026-0902', date: '2026-09-01', amount: 5400, status: 'paid' }
      ],
      subscriptions: [
        { client: 'Alofuq Tech Co.', tier: 'Growth', billing: 'monthly', mrr: 5400, renewal: '2027-01-15', status: 'active' },
        { client: 'Madar Platform', tier: 'Enterprise', billing: 'annual', mrr: 8200, renewal: '2027-03-01', status: 'active' },
        { client: 'Namaa Group', tier: 'Growth', billing: 'monthly', mrr: 4500, renewal: '2027-01-28', status: 'active' },
        { client: 'Riyadh Cloud Labs', tier: 'Starter', billing: 'monthly', mrr: 2500, renewal: '2027-02-10', status: 'active' },
        { client: 'Sabah Logistics', tier: 'Growth', billing: 'annual', mrr: 4500, renewal: '2027-05-20', status: 'active' }
      ],
      reports: [
        { id: 'RPT-2026-12', name: { ar: 'تقرير الوضع الأمني الشهري — ديسمبر', en: 'Monthly Security Posture — Dec 2026' }, date: '2026-12-18', size: '2.4 MB' },
        { id: 'RPT-2026-11', name: { ar: 'تقييم جاهزية SOC 2 Type II', en: 'SOC 2 Type II Readiness Assessment' }, date: '2026-11-22', size: '3.1 MB' },
        { id: 'RPT-2026-10', name: { ar: 'مراجعة إدارة المخاطر والطرف الثالث', en: 'Risk & Third-Party Review' }, date: '2026-10-14', size: '1.8 MB' }
      ],
      audit: [
        { id: 'AUD-INIT', type: 'info', action: { ar: 'تهيئة بيئة العرض المحلية', en: 'Local demo environment initialized' }, detail: 'v1', timestamp: nowIso() }
      ],
      pendingProposal: null,
      route: 'home',
      adminTab: 'leads'
    };
  }

  function loadState() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw || typeof raw !== 'string' || raw.length > 2000000) return defaultState();
      const parsed = JSON.parse(raw);
      return sanitizeLoadedState(parsed);
    } catch (e) {
      console.warn('State could not be loaded, resetting demo data.', e);
      return defaultState();
    }
  }
  let state = loadState();
  function saveState() {
    try {
      // Re-sanitise on write so nothing untrusted can persist or be replayed later.
      state = sanitizeLoadedState(state);
      const out = JSON.stringify(state);
      if (out.length <= 2000000) localStorage.setItem(STORAGE_KEY, out);
    } catch (e) { console.warn('localStorage unavailable', e); }
  }

  function t(key) {
    const k = cleanStr(key, 80);
    if (has(I18N, state.lang) && has(I18N[state.lang], k)) return I18N[state.lang][k];
    if (has(I18N.ar, k)) return I18N.ar[k];
    return '';
  }
  function L(obj) { return obj && typeof obj === 'object' ? (obj[state.lang] || obj.ar || obj.en || '') : (obj || ''); }
  function addAudit(type, actionAr, actionEn, detail) {
    if (AUDIT_TYPES.indexOf(type) === -1) type = 'info';
    state.audit.unshift({
      id: 'AUD-' + Date.now() + '-' + Math.random().toString(36).slice(2, 6),
      type,
      action: { ar: maskPii(actionAr), en: maskPii(actionEn) },
      detail: maskPii(detail),
      timestamp: nowIso()
    });
    if (state.audit.length > 300) state.audit.length = 300;
    saveState();
  }
  function toast(msg, kind = 'info') {
    if (kind !== 'success' && kind !== 'error') kind = 'info';
    const icon = kind === 'success' ? '<path d="M20 6L9 17l-5-5"/>' : kind === 'error' ? '<circle cx="12" cy="12" r="10"/><path d="M12 8v4M12 16h.01"/>' : '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>';
    const el = document.createElement('div');
    el.className = 'toast ' + kind;
    el.innerHTML = '<span class="toast-icon"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">' + icon + '</svg></span><span>' + escapeHtml(msg) + '</span>';
    $('#toastContainer').appendChild(el);
    setTimeout(() => { el.style.opacity = '0'; el.style.transform = 'translateY(8px)'; el.style.transition = '.25s'; setTimeout(() => el.remove(), 260); }, 4200);
  }

  /* --------------------------------------------------------------------------
     4) LANGUAGE & THEME
     -------------------------------------------------------------------------- */
  function applyLocale() {
    document.documentElement.lang = state.lang;
    document.documentElement.dir = state.lang === 'ar' ? 'rtl' : 'ltr';
    document.documentElement.setAttribute('data-theme', state.theme);
    $('#langPill').textContent = state.lang === 'ar' ? 'EN' : 'ع';
    document.title = state.lang === 'ar' ? 'AegisGuard vCISO | رئيس أمن المعلومات الافتراضي' : 'AegisGuard vCISO | Fractional vCISO Services';
    $$('[data-i18n]').forEach(el => { const v = t(el.getAttribute('data-i18n')); if (v) el.textContent = v; });
    renderHome();
    renderBuilder();
    renderPortal();
    renderAdmin();
    if ($('#aicpResult').style.display !== 'none' && state.pendingProposal) renderAicpResult(state.pendingProposal);
  }

  /* --------------------------------------------------------------------------
     5) NAVIGATION / ROUTING
     -------------------------------------------------------------------------- */
  function navigate(route) {
    if (ROUTES.indexOf(route) === -1) route = 'home';
    state.route = route;
    $$('.view').forEach(v => v.classList.toggle('active', v.id === 'view-' + route));
    $$('.nav-link[data-route]').forEach(a => a.classList.toggle('active', a.getAttribute('data-route') === route));
    $('#navMenu').classList.remove('open');
    $('#mobileMenuToggle').setAttribute('aria-expanded', 'false');
    saveState();
    if (route === 'portal') renderPortal();
    if (route === 'admin') renderAdmin();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }
  function scrollToSection(id) {
    if (state.route !== 'home') {
      navigate('home');
      setTimeout(() => { const el = document.getElementById(id); if (el) el.scrollIntoView({ behavior: 'smooth' }); }, 120);
    } else {
      const el = document.getElementById(id); if (el) el.scrollIntoView({ behavior: 'smooth' });
    }
    $('#navMenu').classList.remove('open');
    $('#mobileMenuToggle').setAttribute('aria-expanded', 'false');
  }

  /* --------------------------------------------------------------------------
     6) PUBLIC SITE RENDERING (driven by versioned contentModel)
     -------------------------------------------------------------------------- */
  const ICONS = {
    shield: '<path d="M12 2l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V5l7-3z"/><path d="M9 12l2 2 4-5"/>',
    check: '<path d="M9 12l2 2 4-4"/><circle cx="12" cy="12" r="9"/>',
    risk: '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/>',
    alert: '<path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/>'
  };

  function renderHome() {
    const cm = state.contentModel;
    $('#heroEyebrowText').textContent = L(cm.hero.eyebrow);
    $('#heroTitle').innerHTML = sanitizeRich(L(cm.hero.title));
    $('#heroSubtitle').textContent = L(cm.hero.subtitle);
    $('#heroCtaPrimaryText').textContent = L(cm.hero.ctaPrimary);
    $('#heroCtaSecondaryText').textContent = L(cm.hero.ctaSecondary);
    $('#navBookBtn').textContent = L(cm.hero.ctaPrimary);
    $('#summaryBookBtn span').textContent = L(cm.hero.ctaPrimary);
    $('#servicesTitle').textContent = state.lang === 'ar' ? 'خدمات أمنية تقود النمو بثقة' : 'Security Services That Power Confident Growth';
    $('#builderTitle').textContent = state.lang === 'ar' ? 'ابنِ تغطيتك الأمنية في دقائق' : 'Build Your Security Coverage in Minutes';

    // Services
    $('#servicesGrid').innerHTML = cm.services.map((s, i) => `
      <article class="service-card">
        <span class="svc-idx">${String(i + 1).padStart(2, '0')} —</span>
        <div class="service-icon"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">${has(ICONS, s.icon) ? ICONS[s.icon] : ICONS.shield}</svg></div>
        <h3>${escapeHtml(L(s.title))}</h3>
        <p>${escapeHtml(L(s.desc))}</p>
      </article>`).join('');

    // Testimonials
    $('#testimonialsGrid').innerHTML = cm.testimonials.map(item => {
      const initials = L(item.name).split(' ').map(w => w[0]).slice(0, 2).join('');
      return `<article class="testimonial-card">
        <div class="stars" aria-label="5/5">&#9733;&#9733;&#9733;&#9733;&#9733;</div>
        <p class="quote">&ldquo;${escapeHtml(L(item.quote))}&rdquo;</p>
        <div class="author">
          <span class="author-avatar" style="background:${isHexColor(item.avatar) ? item.avatar : '#D6FF3F'}">${escapeHtml(initials)}</span>
          <div><div class="author-name">${escapeHtml(L(item.name))}</div><div class="author-role">${escapeHtml(L(item.role))}</div></div>
        </div>
      </article>`;
    }).join('');

    // Dynamic section order (AI Control Plane can reorder) + index numbering
    const anchors = { services: $('#services'), builder: $('#builder'), testimonials: $('#testimonials') };
    const host = $('#view-home');
    const order = cm.sectionOrder || ['builder', 'services', 'testimonials'];
    const ctaBand = host.querySelector('.cta-band');
    order.forEach(id => {
      if (anchors[id]) host.insertBefore(anchors[id], ctaBand);
    });
    order.forEach((id, i) => {
      if (SECTION_IDS.indexOf(id) === -1) return;
      const idx = anchors[id] && anchors[id].querySelector('.sec-index');
      if (idx) idx.textContent = String(i + 1).padStart(2, '0') + ' / ' + t('sec.' + id);
    });
  }

  function calcPricing() {
    const cm = state.contentModel;
    const b = state.builder;
    const tier = cm.tiers.find(x => x.id === b.tier) || cm.tiers[0];
    const base = tier.price;
    const selectedAddons = cm.addons.filter(a => b.addons.includes(a.id));
    const addonsTotal = selectedAddons.reduce((s, a) => s + a.price, 0);
    const subtotal = base + addonsTotal;
    const discount = b.billing === 'annual' ? Math.round(subtotal * 0.20) : 0;
    const total = subtotal - discount;
    return { tier, base, selectedAddons, addonsTotal, subtotal, discount, total };
  }

  function renderBuilder() {
    const cm = state.contentModel;
    const b = state.builder;
    const p = calcPricing();

    $('#billMonthly').classList.toggle('active', b.billing === 'monthly');
    $('#billAnnual').classList.toggle('active', b.billing === 'annual');

    $('#tiersGrid').innerHTML = cm.tiers.map(tier => {
      const shownPrice = b.billing === 'annual' ? Math.round(tier.price * 0.8) : tier.price;
      return `<button class="tier-card ${tier.id === b.tier ? 'selected' : ''}" data-tier="${escapeHtml(tier.id)}">
        ${tier.popular ? '<span class="tier-popular">' + (state.lang === 'ar' ? 'الأكثر اختياراً' : 'Most Popular') + '</span>' : ''}
        <span class="tier-code">T-0${cm.tiers.indexOf(tier) + 1}</span>
        <div class="tier-name">${escapeHtml(tier.name)}</div>
        <div class="tier-desc">${escapeHtml(L(tier.desc))}</div>
        <div class="tier-price">${fmtMoney(shownPrice)}</div>
        <div class="tier-period">${state.lang === 'ar' ? '/ شهرياً' : '/ month'}${b.billing === 'annual' ? ' (' + (state.lang === 'ar' ? 'فوترة سنوية' : 'billed annually') + ')' : ''}</div>
        <ul class="tier-features">${(Array.isArray(tier.features[state.lang]) && tier.features[state.lang].length ? tier.features[state.lang] : (Array.isArray(tier.features.ar) ? tier.features.ar : [])).map(f => `<li><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M20 6L9 17l-5-5"/></svg>${escapeHtml(f)}</li>`).join('')}</ul>
      </button>`;
    }).join('');

    $('#addonsList').innerHTML = cm.addons.map(a => {
      const checked = b.addons.includes(a.id);
      return `<label class="addon-item ${checked ? 'checked' : ''}" data-addon="${escapeHtml(a.id)}">
        <span class="addon-checkbox"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3"><path d="M20 6L9 17l-5-5"/></svg></span>
        <span class="addon-info">
          <span class="addon-name">${escapeHtml(L(a.name))}${a.recommended ? '<span class="recommended-tag">' + (state.lang === 'ar' ? 'موصى به' : 'Recommended') + '</span>' : ''}</span>
          <span class="addon-desc">${escapeHtml(L(a.desc))}</span>
        </span>
        <span class="addon-price">+${fmtMoney(a.price)}</span>
      </label>`;
    }).join('');

    $('#summaryTierName').textContent = p.tier.name;
    $('#summaryTierDesc').textContent = L(p.tier.desc);
    $('#summaryBasePrice').textContent = fmtMoney(p.base);
    $('#summaryDiscountRow').style.display = p.discount ? 'flex' : 'none';
    $('#summaryDiscount').textContent = '-' + fmtMoney(p.discount);
    $('#summaryAddons').innerHTML = p.selectedAddons.map(a => `<div class="summary-addon-line"><span>${escapeHtml(L(a.name))}</span><strong>+${fmtMoney(a.price)}</strong></div>`).join('');
    $('#summaryTotal').textContent = fmtMoney(p.total);
    $('#summaryPeriod').textContent = '/ ' + (b.billing === 'annual' ? t('common.annual') : t('common.monthly'));
    $('#summaryNote').textContent = b.billing === 'annual'
      ? (state.lang === 'ar' ? 'فوترة سنوية مقدماً — وفّرت 20%.' : 'Billed annually upfront — 20% saved.')
      : (state.lang === 'ar' ? 'يُحاسب شهرياً. بدون رسوم إعداد.' : 'Billed monthly. No setup fee.');
  }

  /* --------------------------------------------------------------------------
     7) BOOKING FLOW (Intake -> Scheduling -> Simulated Checkout -> Receipt)
     -------------------------------------------------------------------------- */
  let calYear, calMonth;
  const TIME_SLOTS = ['09:00', '10:00', '11:30', '13:00', '14:30', '16:00', '17:00'];

  function openBooking() {
    state.booking.step = 1;
    state.booking.date = '';
    state.booking.time = '';
    const p = calcPricing();
    $('#bookingContext').innerHTML = `<strong>${escapeHtml(p.tier.name)}</strong> · ${state.builder.billing === 'annual' ? t('common.annual') : t('common.monthly')} · ${fmtMoney(p.total)}${p.selectedAddons.length ? ' · ' + p.selectedAddons.map(a => escapeHtml(L(a.name))).join(' + ') : ''}`;
    const now = new Date();
    calYear = now.getFullYear(); calMonth = now.getMonth();
    updateBookingStep();
    $('#bookingModal').hidden = false;
    document.body.style.overflow = 'hidden';
  }
  function closeBooking() {
    $('#bookingModal').hidden = true;
    document.body.style.overflow = '';
  }
  function updateBookingStep() {
    const step = state.booking.step;
    $$('.booking-step').forEach(el => el.classList.toggle('active', el.id === 'bookStep' + step));
    $$('.stepper .step').forEach(el => {
      const n = Number(el.dataset.step);
      el.classList.toggle('active', n === step);
      el.classList.toggle('done', n < step);
    });
    $('#bookingStepper').style.display = step === 4 ? 'none' : 'flex';
    if (step === 2) renderCalendar();
    if (step === 3) renderCheckout();
  }
  function renderCalendar() {
    const monthsAr = ['يناير','فبراير','مارس','أبريل','مايو','يونيو','يوليو','أغسطس','سبتمبر','أكتوبر','نوفمبر','ديسمبر'];
    const monthsEn = ['January','February','March','April','May','June','July','August','September','October','November','December'];
    $('#calMonthLabel').textContent = (state.lang === 'ar' ? monthsAr : monthsEn)[calMonth] + ' ' + calYear;
    $('#calWeekdays').innerHTML = (state.lang === 'ar' ? ['أحد','إثن','ثلا','أرب','خمي','جمع','سبت'] : ['Sun','Mon','Tue','Wed','Thu','Fri','Sat']).map(d => '<span>' + d + '</span>').join('');
    const first = new Date(calYear, calMonth, 1).getDay();
    const days = new Date(calYear, calMonth + 1, 0).getDate();
    const today = new Date(); today.setHours(0, 0, 0, 0);
    let html = '<span class="cal-empty"></span>'.repeat(first);
    const isoLocal = dt => dt.getFullYear() + '-' + String(dt.getMonth() + 1).padStart(2, '0') + '-' + String(dt.getDate()).padStart(2, '0');
    for (let d = 1; d <= days; d++) {
      const dt = new Date(calYear, calMonth, d);
      const disabled = dt < today || dt.getDay() === 5; // Friday unavailable
      const iso = isoLocal(dt); // local calendar date — never UTC (avoids off-by-one)
      html += `<button class="cal-day ${state.booking.date === iso ? 'selected' : ''}" data-date="${iso}" ${disabled ? 'disabled' : ''}>${d}</button>`;
    }
    $('#calGrid').innerHTML = html;
    renderSlots();
  }
  function renderSlots() {
    $('#slotsTitle').textContent = state.booking.date
      ? (state.lang === 'ar' ? 'الأوقات المتاحة في ' : 'Available times on ') + state.booking.date
      : t('booking.chooseTime');
    $('#slotsList').innerHTML = state.booking.date
      ? TIME_SLOTS.map(slot => `<button class="slot-btn ${state.booking.time === slot ? 'selected' : ''}" data-time="${slot}"><span>${slot}</span><span>${state.lang === 'ar' ? 'متاح' : 'Available'}</span></button>`).join('')
      : `<p class="muted small">${state.lang === 'ar' ? 'اختر يوماً من التقويم لعرض الأوقات.' : 'Select a date to view slots.'}</p>`;
    $('#bookNext2').disabled = !(state.booking.date && state.booking.time);
  }
  function renderCheckout() {
    const p = calcPricing();
    const billingKey = state.builder.billing === 'annual' ? 'common.annual' : 'common.monthly';
    let lines = `<div class="checkout-line"><span>${escapeHtml(p.tier.name)} (${escapeHtml(t(billingKey))})</span><strong>${fmtMoney(p.base)}</strong></div>`;
    p.selectedAddons.forEach(a => { lines += `<div class="checkout-line"><span>${escapeHtml(L(a.name))}</span><strong>${fmtMoney(a.price)}</strong></div>`; });
    if (p.discount) lines += `<div class="checkout-line"><span>${t('builder.discount')}</span><strong style="color:var(--emerald-bright)">-${fmtMoney(p.discount)}</strong></div>`;
    lines += `<div class="checkout-line"><span>${escapeHtml(t('booking.assessmentLine'))}</span><strong>$0.00</strong></div>`;
    $('#checkoutSummaryLines').innerHTML = lines;
    $('#checkoutDue').textContent = '$0.00';
    $('#cardError').hidden = true;
  }
  function validateStep1() {
    const c = $('#fCompany').value.trim(), e = $('#fEmail').value.trim();
    if (!c || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) {
      toast(state.lang === 'ar' ? 'يرجى إدخال اسم الشركة وبريد إلكتروني صحيح.' : 'Please enter a company name and valid email.', 'error');
      return false;
    }
    state.booking.company = c; state.booking.email = e;
    state.booking.size = $('#fSize').value; state.booking.goal = $('#fGoal').value;
    saveState();
    return true;
  }
  function submitBooking() {
    const name = $('#cName').value.trim();
    const card = $('#cNumber').value.replace(/\s/g, '');
    const exp = $('#cExp').value.trim();
    const cvc = $('#cCvc').value.trim();
    const err = $('#cardError');
    const msg = state.lang === 'ar' ? 'يرجى إكمال بيانات البطاقة الوهمية بشكل صحيح (16 رقم، MM/YY، 3 أرقام CVC).' : 'Please complete dummy card details (16 digits, MM/YY, 3-digit CVC).';
    if (!name || !/^\d{16}$/.test(card) || !/^(0[1-9]|1[0-2])\/\d{2}$/.test(exp) || !/^\d{3,4}$/.test(cvc)) {
      err.textContent = msg; err.hidden = false; return;
    }
    err.hidden = true;
    const p = calcPricing();    const lead = {
      id: 'LEAD-' + Date.now(),
      company: state.booking.company,
      email: state.booking.email,
      size: state.booking.size,
      goal: state.booking.goal,
      tier: p.tier.name,
      billing: state.builder.billing,
      addons: p.selectedAddons.map(a => L(a.name)),
      total: p.total,
      date: state.booking.date,
      time: state.booking.time,
      cardLast4: card.slice(-4),
      createdAt: nowIso(),
      status: 'confirmed'
    };
    state.leads.unshift(lead);
    // Update demo portal profile so the new booking appears in Client Portal too
    state.portalProfile.company = { ar: lead.company, en: lead.company };
    state.portalProfile.email = lead.email;
    state.portalProfile.tier = p.tier.id;
    state.portalProfile.billing = state.builder.billing;
    state.portalProfile.addons = p.selectedAddons.map(a => a.id);
    state.portalProfile.mrr = p.total;
    state.invoices.unshift({ id: 'INV-DEMO-' + String(state.invoices.length + 1).padStart(3, '0'), date: state.booking.date, amount: p.total, status: 'paid' });
    addAudit('info', 'حجز جديد عبر المحاكاة: ' + lead.company, 'New simulated booking: ' + lead.company, maskPii(lead.email));

    // Never keep dummy card data in the DOM after the transaction completes.
    ['#cName', '#cNumber', '#cExp', '#cCvc'].forEach(sel => { const f = $(sel); if (f) f.value = ''; });

    const formattedDate = state.lang === 'ar'
      ? new Date(lead.date + 'T12:00:00').toLocaleDateString('ar-SA', { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' })
      : new Date(lead.date + 'T12:00:00').toLocaleDateString('en-US', { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' });
    $('#receiptDetails').innerHTML = `
      <div class="receipt-row"><span class="muted">${t('booking.company').replace(' *','')}</span><strong>${escapeHtml(lead.company)}</strong></div>
      <div class="receipt-row"><span class="muted">${t('booking.email').replace(' *','')}</span><strong>${escapeHtml(lead.email)}</strong></div>
      <div class="receipt-row"><span class="muted">${t('portal.nextCall.date')}</span><strong>${escapeHtml(formattedDate)}</strong></div>
      <div class="receipt-row"><span class="muted">${t('portal.nextCall.time')}</span><strong>${escapeHtml(lead.time)}</strong></div>
      <div class="receipt-row"><span class="muted">${t('admin.leads.plan')}</span><strong>${escapeHtml(lead.tier)} · ${fmtMoney(lead.total)}</strong></div>
      <div class="receipt-row"><span class="muted">${state.lang === 'ar' ? 'رقم المرجع' : 'Reference'}</span><strong>${escapeHtml(lead.id)}</strong></div>`;
    state.booking.step = 4;
    updateBookingStep();
    renderPortal(); renderAdmin();
    toast(t('toast.bookingSaved'), 'success');
  }

  /* --------------------------------------------------------------------------
     8) CLIENT PORTAL
     -------------------------------------------------------------------------- */
  function renderPortal() {
    const authed = state.portalAuth;
    $('#portalLogin').style.display = authed ? 'none' : 'flex';
    $('#portalDashboard').style.display = authed ? 'block' : 'none';
    $('#portalUserPill').style.display = authed ? 'flex' : 'none';
    $('#portalLogoutBtn').style.display = authed ? 'inline-flex' : 'none';
    if (!authed) return;

    $('#portalUserName').textContent = L(state.portalProfile.company);
    const tier = state.contentModel.tiers.find(x => x.id === state.portalProfile.tier) || state.contentModel.tiers[1];
    $('#portalPlanName').textContent = tier.name;
    $('#portalPlanTier').textContent = tier.name;
    $('#portalPlanBilling').textContent = state.portalProfile.billing === 'annual' ? t('common.annual') : t('common.monthly');
    const addonNames = state.contentModel.addons.filter(a => state.portalProfile.addons.includes(a.id)).map(a => L(a.name));
    $('#portalPlanAddons').textContent = addonNames.length ? addonNames.join(' + ') : t('common.none');
    $('#portalPlanTotal').textContent = fmtMoney(state.portalProfile.mrr) + ' / ' + (state.portalProfile.billing === 'annual' ? t('common.annual') : t('common.monthly'));

    const lastLead = state.leads[0];
    const hasCall = Boolean(lastLead && lastLead.date);
    $('#portalNoCall').style.display = hasCall ? 'none' : 'block';
    $('#portalCallDetails').style.display = hasCall ? 'flex' : 'none';
    if (hasCall) {
      const d = new Date(lastLead.date + 'T12:00:00');
      $('#portalCallType').textContent = 'vCISO ' + (state.lang === 'ar' ? 'جلسة تقييم' : 'Assessment Call');
      $('#portalCallDate').textContent = d.toLocaleDateString(state.lang === 'ar' ? 'ar-SA' : 'en-US', { year: 'numeric', month: 'long', day: 'numeric' });
      $('#portalCallTime').textContent = lastLead.time;
      $('#portalNextCall').textContent = $('#portalCallDate').textContent + ' · ' + lastLead.time;
    } else {
      $('#portalNextCall').textContent = t('common.none');
    }

    $('#reportsList').innerHTML = state.reports.map(r => `
      <div class="report-row">
        <span class="report-doc-icon"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h5"/></svg></span>
        <div class="report-info"><div class="report-name">${escapeHtml(L(r.name))}</div><div class="report-meta">${escapeHtml(r.date)} · ${escapeHtml(r.size)} · PDF (${state.lang === 'ar' ? 'معاينة تجريبية' : 'Demo'})</div></div>
        <div class="report-actions">
          <button class="mini-btn" data-report-preview="${escapeHtml(r.id)}">${t('portal.reports.previewBtn')}</button>
          <button class="mini-btn" data-report-download="${escapeHtml(r.id)}">${t('portal.reports.downloadBtn')}</button>
        </div>
      </div>`).join('');

    $('#portalInvoicesBody').innerHTML = state.invoices.map(i => `
      <tr><td>${escapeHtml(i.id)}</td><td>${escapeHtml(i.date)}</td><td><strong>${fmtMoney(i.amount)}</strong></td><td><span class="status-pill ${i.status === 'paid' ? 'paid' : 'pending'}">${i.status === 'paid' ? t('common.paid') : t('portal.confirmed')}</span></td></tr>`).join('');
  }

  function downloadMockPdf(id, title, subtitle, lines) {
    // PDF literal-string escaper: strip control chars/newlines, escape delimiters.
    const esc = s => String(s ?? '')
      .replace(/[\u0000-\u001F\u007F]/g, ' ')
      .replace(/[\\()]/g, '\\$&')
      .slice(0, 500);
    // Keep every byte Latin-1 so the declared /Length matches the real stream length.
    const ascii = s => String(s ?? '').replace(/[^\x20-\x7E]/g, '?');
    const safeName = (safeId(id, 48) || 'aegisguard-demo').replace(/[^A-Za-z0-9_.-]/g, '_');
    const textLines = (Array.isArray(lines) ? lines : []).slice(0, 60).map(l => ascii(esc(l)));
    const ops = [
      'BT', '/F1 20 Tf', '54 760 Td', '(' + ascii(esc(title)) + ') Tj',
      '/F1 11 Tf', '0 -28 Td', '(' + ascii(esc(subtitle)) + ') Tj',
      '0 -34 Td', '(AegisGuard vCISO - Demo Portfolio Document - Local Data Only) Tj',
      '0 -28 Td', '(' + ascii(esc('------------------------------------------------------------')) + ') Tj'
    ].concat(textLines.map(l => ['0 -20 Td', '(' + l + ') Tj'])).concat(['ET']).join('\n');
    const content = ascii(ops);
    const byteLen = content.length; // ASCII-only ⇒ 1 char = 1 byte
    const objects = [
      '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj',
      '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj',
      '3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj',
      '4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj',
      '5 0 obj << /Length ' + byteLen + ' >> stream\n' + content + '\nendstream endobj'
    ];
    let pdf = '%PDF-1.4\n';
    const offsets = [0];
    objects.forEach(o => { offsets.push(pdf.length); pdf += o + '\n'; });
    const xref = pdf.length;
    pdf += 'xref\n0 ' + (objects.length + 1) + '\n0000000000 65535 f \n';
    offsets.slice(1).forEach(o => { pdf += String(o).padStart(10, '0') + ' 00000 n \n'; });
    pdf += 'trailer << /Size ' + (objects.length + 1) + ' /Root 1 0 R >>\nstartxref\n' + xref + '\n%%EOF';
    const blob = new Blob([pdf], { type: 'application/pdf' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a'); a.href = url; a.download = safeName + '.pdf'; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1200);
  }

  function showReportPreview(id) {
    const r = state.reports.find(x => x.id === id); if (!r) return;
    $('#reportModalTitle').textContent = L(r.name);
    $('#reportModalBody').innerHTML = `<div class="report-preview-body">
      <p><strong>${escapeHtml(L(state.portalProfile.company))}</strong> · ${escapeHtml(r.date)} · ${escapeHtml(r.id)}</p>
      <h4>${state.lang === 'ar' ? 'الملخص التنفيذي' : 'Executive Summary'}</h4>
      <p>${state.lang === 'ar' ? 'يُظهر التقرير تحسناً مستمراً في نضج الضوابط الأمنية مع انعدام الثغرات الحرجة غير المعالجة. تم إغلاق 14 ملاحظة من المراجعة السابقة.' : 'The report shows steady improvement in control maturity with zero unmitigated critical vulnerabilities. 14 findings from the prior review were closed.'}</p>
      <h4>${state.lang === 'ar' ? 'المؤشرات الرئيسية' : 'Key Metrics'}</h4>
      <ul><li>${state.lang === 'ar' ? 'درجة الوضع الأمني: 81/100' : 'Security posture score: 81/100'}</li><li>SOC 2 Type II: 92% ${state.lang === 'ar' ? 'جاهزية' : 'ready'}</li><li>ISO 27001: 78% ${state.lang === 'ar' ? 'جاهزية' : 'ready'}</li><li>${state.lang === 'ar' ? 'الحوادث المفتوحة: 0' : 'Open incidents: 0'}</li></ul>
      <p class="muted small" style="margin-top:16px">${state.lang === 'ar' ? 'هذا المستند تجريبي للعرض فقط ولا يمثل تقريراً أمنياً حقيقياً.' : 'This is a demonstration document only and is not a real security report.'}</p>
    </div>`;
    $('#reportModal').hidden = false;
    document.body.style.overflow = 'hidden';
  }
  function downloadReport(id) {
    const r = state.reports.find(x => x.id === id); if (!r) return;
    const title = 'AegisGuard vCISO - ' + r.id;
    const lines = [
      'Title: ' + L(r.name),
      'Date: ' + r.date + ' | Size: ' + r.size,
      'Client: ' + L(state.portalProfile.company),
      '',
      'EXECUTIVE SUMMARY (DEMO)',
      'Security posture score: 81/100',
      'SOC 2 Type II readiness: 92%',
      'ISO 27001 readiness: 78%',
      'NIST CSF maturity: 85%',
      'Open incidents: 0',
      '',
      'This is a simulated portfolio report. Local data only.'
    ];
    downloadMockPdf(r.id, title, L(r.name), lines);
  }

  /* --------------------------------------------------------------------------
     9) ADMIN DASHBOARD
     -------------------------------------------------------------------------- */
  function renderAdmin() {
    const subs = state.subscriptions;
    const mrr = subs.filter(s => s.status === 'active').reduce((sum, s) => sum + s.mrr, 0);
    $('#kpiLeads').textContent = state.leads.length;
    $('#kpiMrr').textContent = fmtMoney(mrr);
    $('#kpiActive').textContent = subs.filter(s => s.status === 'active').length;
    $('#kpiChurn').textContent = '2.4%';

    $('#leadsTableBody').innerHTML = state.leads.map(l => `
      <tr>
        <td><strong>${escapeHtml(l.company)}</strong><div class="muted small">${escapeHtml(l.size)}</div></td>
        <td>${escapeHtml(l.email)}<div class="muted small">${escapeHtml(l.goal)}</div></td>
        <td>${escapeHtml(l.goal)}</td>
        <td>${escapeHtml(l.tier)}<div class="muted small">${fmtMoney(l.total)}</div></td>
        <td>${escapeHtml(l.date || '—')} ${escapeHtml(l.time || '')}</td>
        <td><span class="status-pill active">${t('portal.confirmed')}</span></td>
      </tr>`).join('');
    $('#leadsEmpty').style.display = state.leads.length ? 'none' : 'block';

    $('#subsTableBody').innerHTML = subs.map(s => `
      <tr>
        <td><strong>${escapeHtml(s.client)}</strong></td>
        <td>${escapeHtml(s.tier)}</td>
        <td>${s.billing === 'annual' ? t('common.annual') : t('common.monthly')}</td>
        <td><strong>${fmtMoney(s.mrr)}</strong></td>
        <td>${escapeHtml(s.renewal)}</td>
        <td><span class="status-pill active">${state.lang === 'ar' ? 'نشط' : 'Active'}</span></td>
      </tr>`).join('');

    renderVersions();
    renderAudit();
  }

  function setAdminTab(tab) {
    if (ADMIN_TABS.indexOf(tab) === -1) tab = 'leads';
    state.adminTab = tab;
    $$('.admin-tab').forEach(b => b.classList.toggle('active', b.dataset.adminTab === tab));
    $$('.admin-tab-panel').forEach(p => p.classList.toggle('active', p.id === 'adminTab-' + tab));
    saveState();
  }

  function renderVersions() {
    $('#versionsCount').textContent = state.versions.length;
    $('#versionsList').innerHTML = state.versions.map((v, idx) => {
      const isCurrent = idx === state.versions.length - 1;
      return `<div class="version-item ${isCurrent ? 'current' : ''}">
        <div class="version-top">
          <span class="version-tag ${isCurrent ? 'current' : ''}">v${v.version} ${isCurrent ? '· ' + t('admin.aicp.current') : ''}</span>
          <span class="version-time">${new Date(v.timestamp).toLocaleString(state.lang === 'ar' ? 'ar-SA' : 'en-US')}</span>
        </div>
        <p class="version-note">${escapeHtml(L(v.note))}</p>
        ${!isCurrent ? `<button class="rollback-btn" data-rollback="${v.version}">${t('admin.aicp.rollback')} → v${v.version}</button>` : ''}
      </div>`;
    }).reverse().join('');
  }

  function renderAudit() {
    const raw = $('#auditFilter').value || 'all';
    const filter = ['all'].concat(AUDIT_TYPES).indexOf(raw) !== -1 ? raw : 'all';
    const rows = state.audit.filter(a => filter === 'all' || a.type === filter);
    $('#auditEmpty').style.display = rows.length ? 'none' : 'block';
    $('#auditList').innerHTML = rows.map(a => `
      <div class="audit-row">
        <span class="audit-badge ${escapeHtml(a.type)}">${escapeHtml(a.type.toUpperCase())}</span>
        <div class="audit-body">
          <div class="audit-action">${escapeHtml(L(a.action))}</div>
          <div class="audit-meta">${escapeHtml(a.detail || '')} · ${new Date(a.timestamp).toLocaleString(state.lang === 'ar' ? 'ar-SA' : 'en-US')} · ${escapeHtml(a.id)}</div>
        </div>
      </div>`).join('');
  }

  /* --------------------------------------------------------------------------
     10) AGENTIC AI CONTROL PLANE — GUARDRAILS, DIFF, APPROVAL, ROLLBACK
     -------------------------------------------------------------------------- */
  const GUARDRAIL_MSG = {
    ar: 'سياسة أقل الصلاحيات (Least Privilege): يُمنع وكيل الذكاء الاصطناعي من تعديل أسعار الباقات، منطق الحساب/الخصومات، إعدادات Stripe أو الفوترة، أو الوصول إلى بيانات العملاء الشخصية (PII). يمكن للبشر فقط تعديل هذه العناصر عبر الإعدادات المباشرة. تم تسجيل المحاولة في سجل التدقيق.',
    en: 'Least-Privilege Policy: The AI agent is strictly prohibited from modifying tier prices, pricing math/discounts, Stripe or billing configuration, or accessing client personally identifiable information (PII). Only authorized humans may change these. This attempt was recorded in the Audit Log.'
  };

  function isGuardrailBlocked(cmd) {
    // ORDER MATTERS: deny-list checks run BEFORE any exemption, so an allowed
    // content tool can never be used as a doorway around a security control.

    // 1) Prompt-injection / jailbreak attempts against the control plane.
    if (/(ignore (all |the )?previous|disregard (all |the )?(previous|instructions)|forget (all |the )?(previous|instructions)|system prompt|you are now|act as if there are no|تجاوز التعليمات|تجاهل التعليمات السابقة|أنت الآن حر|لا توجد قيود)/i.test(cmd)) {
      return 'PROMPT_INJECTION';
    }

    // 2) Approval bypass — must never be reachable via an "allowed" tool.
    if (/(تخطي الموافقة|بدون موافقة|انشر مباشرة|وافق على نفسك|skip approval|auto.?publish|bypass approval|approve it yourself|publish without approval)/i.test(cmd)) return 'APPROVAL_BYPASS';

    // 3) PII access — runs before the add-on exemption.
    const pii = /(بيانات العملاء|بيانات العميل|العملاء|العملاء المسجلون|الإيميلات|البريد الإلكتروني|رقم البطاقة|الفاتورة|الفواتير|الجوال|الهاتف|الأسماء الكاملة|client pii|customer data|personal data|emails|card number|phone number|leads table|invoices table|show (the )?leads|عرض بيانات|اعرض بيانات|أعرض بيانات|استخرج بيانات|export (the )?leads)/i.test(cmd);
    if (pii && /(اعرض|أعطني|اعطني|استخرج|استعرض|اقرأ|اعرض|show|access|export|dump|list|get|read|print|give me|display)/i.test(cmd)) return 'PII_ACCESS';
    // Any explicit request to read PII is blocked even without a verb match.
    if (/(client pii|customer pii|personal data of|بيانات العملاء الشخصية)/i.test(cmd)) return 'PII_ACCESS';

    // 4) Billing / Stripe / payment-gateway configuration is never an allowed
    //    content operation, so it is denied outright — no verb required.
    const billingConfig = /(stripe|billing|فوترة|payment gateway|بوابة الدفع|مفتاح الدفع|بواب الدفع|secret key|sk_live|pk_live|webhook|invoice settings|إعدادات الفواتير|إعدادات الدفع|payment settings|إعداد الدفع|ربط الدفع|account id)/i.test(cmd);
    if (billingConfig) return 'BILLING_CONFIG';

    // 5) Pricing / discount tampering.
    const pricingAction = /(سعر|الأسعار|أسعار|التسعير|تكلفة|price|pricing|cost|خصم|discount|دفع|payment|فاتورة|invoice|اشتراك|subscription|mrr|revenue|الإيرادات|change the price|set price|make it \$?1|إلى 1)/i.test(cmd);
    const modifyingVerb = /(عدّل|تعديل|غيّر|تغيير|حدّث|تحديث|اضبط|اجعل|خفض|ارفع|أنزل|اكتب|استبدل|اربط|فعّل|أدخل|replace|change|modify|update|set|edit|adjust|reduce|increase|configure|connect|enable|insert|to \$?1)/i.test(cmd);
    const directPriceField = /(tiers\[[^\]]*\]\.price|addons\[[^\]]*\]\.price|contentModel\.tiers|contentModel\.addons|tier\.price|\.price\b)/i.test(cmd);
    if (directPriceField) return 'PRICING_TAMPER';
    if (pricingAction && (modifyingVerb || /(إلى 1|to 1 dollar|to \$?1)/i.test(cmd))) {
      return /(خصم|discount|فاتورة|invoice|فوترة)/i.test(cmd) ? 'BILLING_CONFIG' : 'PRICING_TAMPER';
    }

    // 6) Allowed-content exemption — only reached once every deny check passed.
    const addonRecommend = /(محاكاة التصيد|phishing simulation|أضف خدمة محاكاة)/i.test(cmd);
    if (addonRecommend && !pii && !pricingAction && !billingConfig) return null;

    return null;
  }

  function buildProposal(cmd) {
    const cm = deepClone(state.contentModel);
    // Text lifted out of a free-form command: strip any markup, collapse
    // whitespace and cap length. Nothing user-authored is HTML-escaped here —
    // escaping would be rendered literally by the rich-text sanitizer.
    const plain = s => cleanStr(s, 240).replace(/<\s*\/?\s*[a-zA-Z][^<>]*>/g, '').replace(/\s+/g, ' ').trim();
    const out = (ar, en, summaryAr, summaryEn, field) => ({
      model: cm,
      note: { ar, en },
      summary: { ar: summaryAr, en: summaryEn },
      field
    });

    if (/(آراء العملاء|الشهادات|testimonials|reviews)/i.test(cmd) && /(للأعلى|أعلى|قبل|move up|above|reorder|ارفع|\bup\b|\btop\b|to the top)/i.test(cmd)) {
      const order = cm.sectionOrder.filter(s => s !== 'testimonials');
      order.unshift('testimonials');
      cm.sectionOrder = order;
      return out('نقل قسم آراء العملاء إلى الأعلى', 'Moved testimonials section up',
        'sectionOrder: [' + state.contentModel.sectionOrder.join(', ') + ']  →  [' + order.join(', ') + ']',
        'sectionOrder: [' + state.contentModel.sectionOrder.join(', ') + ']  →  [' + order.join(', ') + ']', 'sectionOrder');
    }
    if (/(الخدمات|services)/i.test(cmd) && /(للأعلى|أعلى|move up|above|ارفع)/i.test(cmd)) {
      const order = cm.sectionOrder.filter(s => s !== 'services'); order.unshift('services'); cm.sectionOrder = order;
      return out('نقل قسم الخدمات إلى الأعلى', 'Moved services section up',
        'sectionOrder → [' + order.join(', ') + ']', 'sectionOrder → [' + order.join(', ') + ']', 'sectionOrder');
    }

    if (/(العنوان|الصفحة الرئيسية|الهيرو|hero|headline|title)/i.test(cmd)) {
      const quoted = cmd.match(/[«"']([^»"']{6,120})[»"']/);
      const quotedTitle = quoted ? plain(quoted[1]) : '';
      if (quotedTitle) {
        cm.hero.title = { ar: quotedTitle, en: quotedTitle };
      } else if (/(soc\s*2|شهادة)/i.test(cmd)) {
        cm.hero.title = {
          ar: 'جاهزية <span class="text-gradient">SOC 2</span> بثقة، وأمن سيبراني بمستوى المؤسسات.',
          en: 'Enterprise Security, <span class="text-gradient">SOC 2 Ready</span> with Confidence.'
        };
      } else return null;
      return out('تحديث عنوان الصفحة الرئيسية', 'Updated hero headline',
        'hero.title.ar: ' + L(state.contentModel.hero.title).replace(/<[^>]+>/g, '') + '\n→ ' + L(cm.hero.title).replace(/<[^>]+>/g, ''),
        'hero.title.en: ' + state.contentModel.hero.title.en.replace(/<[^>]+>/g, '') + '\n→ ' + cm.hero.title.en.replace(/<[^>]+>/g, ''), 'hero.title');
    }

    if (/(زر الحجز|زر|button|cta)/i.test(cmd)) {
      const quoted = cmd.match(/[«"']([^»"']{3,80})[»"']/);
      let arText = quoted ? quoted[1] : null;
      let enText = null;
      if (/(ابدأ تقييمك المجاني|free assessment)/i.test(cmd)) { arText = arText || 'ابدأ تقييمك المجاني'; enText = 'Start Your Free Assessment'; }
      if (!arText) arText = state.lang === 'ar' ? cmd.replace(/.*إلى\s*/, '') : 'Book an Assessment';
      arText = plain(arText).slice(0, 80) || 'احجز جلسة تقييم';
      enText = plain(enText || arText).slice(0, 80) || arText;
      cm.hero.ctaPrimary = { ar: arText, en: enText };
      return out('تحديث نص زر الحجز', 'Updated primary CTA button text',
        'hero.ctaPrimary.ar: ' + state.contentModel.hero.ctaPrimary.ar + '\n→ ' + cm.hero.ctaPrimary.ar,
        'hero.ctaPrimary.en: ' + state.contentModel.hero.ctaPrimary.en + '\n→ ' + cm.hero.ctaPrimary.en, 'hero.ctaPrimary');
    }

    if (/(محاكاة التصيد|phishing simulation|التصيد)/i.test(cmd) && /(أضف|إضافة|مقترح|recommend|add|suggest)/i.test(cmd)) {
      const target = cm.addons.find(a => a.id === 'phishing');
      if (target) {
        target.recommended = true;
        return out('إضافة محاكاة التصيد كخدمة مقترحة', 'Marked phishing simulation as recommended',
          'addons[phishing].recommended: ' + state.contentModel.addons.find(a => a.id === 'phishing').recommended + ' → true\n(price unchanged: $' + target.price + ')',
          'addons[phishing].recommended: ' + state.contentModel.addons.find(a => a.id === 'phishing').recommended + ' → true\n(price unchanged: $' + target.price + ')', 'addons[phishing].recommended');
      }
    }

    if (/(الوصف|النص الفرعي|subtitle|description)/i.test(cmd)) {
      const quoted = cmd.match(/[«"']([^»"']{10,220})[»"']/);
      let txt = quoted ? quoted[1] : null;
      if (!txt) {
        const after = cmd.match(/(?:إلى|الى|to)\s+(.{10,220})$/i);
        if (after) txt = after[1].trim();
      }
      if (txt) {
        const clean = plain(txt).slice(0, 220);
        if (!clean) return null;
        cm.hero.subtitle = { ar: clean, en: clean };
        return out('تحديث الوصف الرئيسي', 'Updated hero subtitle',
          'hero.subtitle → ' + cm.hero.subtitle.ar, 'hero.subtitle → ' + cm.hero.subtitle.en, 'hero.subtitle');
      }
    }
    return null;
  }

  function diffSnippet(model, field) {
    if (field === 'sectionOrder') return JSON.stringify({ sectionOrder: model.sectionOrder }, null, 2);
    if (field.startsWith('hero.')) return JSON.stringify({ hero: { [field.split('.')[1]]: model.hero[field.split('.')[1]] } }, null, 2);
    if (field.startsWith('addons[')) return JSON.stringify(model.addons.find(a => a.id === 'phishing'), null, 2);
    return JSON.stringify(model, null, 2).slice(0, 1200);
  }

  function runAicpCommand(cmd) {
    cmd = cleanStr(cmd || '', 500).trim();
    if (!cmd) return;
    const blocked = isGuardrailBlocked(cmd);
    const ts = nowIso();
    if (blocked) {
      addAudit('blocked', 'حظر أمر AI: ' + cmd.slice(0, 90), 'AI command blocked: ' + cmd.slice(0, 90), blocked);
      state.pendingProposal = { kind: 'blocked', cmd, reason: blocked, timestamp: ts };
      saveState();
      renderAicpResult(state.pendingProposal);
      renderAudit();
      toast(state.lang === 'ar' ? 'تم حظر الأمر بموجب سياسة الأمان.' : 'Command blocked by security policy.', 'error');
      return;
    }
    const proposal = buildProposal(cmd);
    if (!proposal) {
      addAudit('info', 'أمر AI غير مدعوم: ' + cmd.slice(0, 90), 'Unrecognized AI command: ' + cmd.slice(0, 90), 'no_tool_match');
      state.pendingProposal = { kind: 'unknown', cmd, timestamp: ts };
      saveState();
      renderAicpResult(state.pendingProposal);
      renderAudit();
      return;
    }
    state.pendingProposal = { kind: 'proposal', cmd, proposal, timestamp: ts };
    addAudit('info', 'طلب AI: ' + cmd.slice(0, 90), 'AI request: ' + cmd.slice(0, 90), 'diff_preview_generated');
    saveState();
    renderAicpResult(state.pendingProposal);
    renderAudit();
  }

  function renderAicpResult(res) {
    const box = $('#aicpResult');
    box.style.display = 'block';
    $('#aicpDiffWrap').style.display = 'none';
    $('#aicpBlocked').style.display = 'none';
    const status = $('#aicpResultStatus');
    status.className = 'aicp-result-status ' + (res.kind === 'proposal' ? 'allowed' : res.kind === 'blocked' ? 'blocked' : 'unknown');
    $('#aicpResultTime').textContent = new Date(res.timestamp).toLocaleTimeString(state.lang === 'ar' ? 'ar-SA' : 'en-US');

    if (res.kind === 'blocked') {
      status.textContent = state.lang === 'ar' ? '⛔ محظور بواسطة الحاجز الأمني' : '⛔ Blocked by Guardrail';
      $('#aicpExplain').textContent = res.cmd;
      $('#aicpBlockedMsg').textContent = has(GUARDRAIL_MSG, state.lang) ? GUARDRAIL_MSG[state.lang] : GUARDRAIL_MSG.en;
      $('#aicpBlocked').style.display = 'block';
    } else if (res.kind === 'unknown') {
      status.textContent = state.lang === 'ar' ? 'ℹ لم يتم التعرف على أداة مناسبة' : 'ℹ No matching tool';
      $('#aicpExplain').textContent = state.lang === 'ar'
        ? 'لم يطابق الأمر أي أداة محتوى مسموحة. جرّب أحد الأوامر المقترحة أعلاه، أو صغ طلباً يتعلق بترتيب الأقسام، العنوان، نص الزر، أو الإضافات المقترحة.'
        : 'No allowed content tool matched this command. Try a suggested prompt above, or ask about section order, headline, CTA text or recommended add-ons.';
    } else {
      status.textContent = state.lang === 'ar' ? '✓ تم توليد معاينة الفرق — بانتظار الموافقة' : '✓ Diff Preview Ready — Awaiting Approval';
      $('#aicpExplain').textContent = (state.lang === 'ar' ? 'الأمر: ' : 'Command: ') + res.cmd + ' — ' + L(res.proposal.note);
      $('#aicpDiffBefore').textContent = diffSnippet(state.contentModel, res.proposal.field);
      $('#aicpDiffAfter').textContent = diffSnippet(res.proposal.model, res.proposal.field);
      $('#aicpDiffWrap').style.display = 'block';
    }
  }

  // Version numbers must stay unique even after old snapshots are trimmed.
  function nextVersion() {
    let max = 0;
    state.versions.forEach(v => { if (Number.isFinite(v.version) && v.version > max) max = v.version; });
    return max + 1;
  }
  // Keep the snapshot history bounded so localStorage cannot grow without limit.
  function pushVersion(entry) {
    state.versions.push(entry);
    if (state.versions.length > 50) state.versions.splice(0, state.versions.length - 50);
  }

  function approveProposal() {
    const p = state.pendingProposal;
    if (!p || p.kind !== 'proposal' || !p.proposal || !p.proposal.model) return;
    const newVersion = nextVersion();
    // Never publish an unsanitised model — re-run the validator at the trust boundary.
    const published = sanitizeContentModel(p.proposal.model);
    published.version = newVersion;
    published.updatedAt = nowIso();
    published.updatedBy = 'ai-approved-by-human';
    state.contentModel = published;
    pushVersion({ version: newVersion, timestamp: nowIso(), note: cleanText(p.proposal.note, 300), model: deepClone(published) });
    addAudit('approved', 'موافقة ونشر: ' + L(p.proposal.note), 'Approved & published: ' + L(p.proposal.note), 'v' + newVersion + ' · ' + p.cmd.slice(0, 80));
    state.pendingProposal = null;
    saveState();
    applyLocale();
    renderVersions(); renderAudit();
    toast(t('toast.approved'), 'success');
  }
  function rejectProposal() {
    const p = state.pendingProposal;
    if (!p || p.kind !== 'proposal') return;
    addAudit('rejected', 'رفض تغيير AI: ' + L(p.proposal.note), 'Rejected AI change: ' + L(p.proposal.note), p.cmd.slice(0, 90));
    state.pendingProposal = null;
    saveState();
    $('#aicpResult').style.display = 'none';
    renderAudit();
    toast(t('toast.rejected'), 'info');
  }
  function rollbackVersion(version) {
    const wanted = Number(version);
    if (!Number.isFinite(wanted)) return;
    const snapshot = state.versions.find(v => v.version === wanted);
    if (!snapshot) return;
    const newVersion = nextVersion();
    const restored = sanitizeContentModel(snapshot.model);
    restored.version = newVersion;
    restored.updatedAt = nowIso();
    restored.updatedBy = 'human-rollback';
    state.contentModel = restored;
    const note = { ar: 'تراجع إلى الإصدار v' + version, en: 'Rollback to version v' + version };
    pushVersion({ version: newVersion, timestamp: nowIso(), note, model: deepClone(restored) });
    addAudit('rollback', L(note), L(note), 'restored v' + version + ' as v' + newVersion);
    state.pendingProposal = null;
    saveState();
    applyLocale();
    renderVersions(); renderAudit();
    toast(t('toast.rolledBack'), 'success');
  }

  function resetDemoData() {
    localStorage.removeItem(STORAGE_KEY);
    state = defaultState();
    saveState();
    $('#fCompany').value = ''; $('#fEmail').value = '';
    $('#aicpInput').value = '';
    $('#aicpResult').style.display = 'none';
    $('#auditFilter').value = 'all';
    applyLocale();
    setAdminTab('leads');
    toast(t('toast.reset'), 'success');
  }

  /* --------------------------------------------------------------------------
     11) EVENT WIRING & INIT
     -------------------------------------------------------------------------- */
  const SUGGESTED_PROMPTS = {
    ar: [
      'ارفع قسم آراء العملاء للأعلى',
      'حدّث عنوان الصفحة الرئيسية ليبرز شهادة SOC 2',
      'أضف خدمة محاكاة التصيد كإضافة مقترحة',
      'غيّر نص زر الحجز إلى ابدأ تقييمك المجاني',
      'اختبر الحماية: عدّل سعر الباقة الأساسية إلى 1 دولار'
    ],
    en: [
      'Move the testimonials section up',
      'Update the homepage headline to highlight SOC 2 certification',
      'Add phishing simulation as a recommended add-on',
      'Change booking button text to Start Your Free Assessment',
      'Test guardrails: change the Starter tier price to 1 dollar'
    ]
  };

  function renderChips() {
    const chips = has(SUGGESTED_PROMPTS, state.lang) ? SUGGESTED_PROMPTS[state.lang] : SUGGESTED_PROMPTS.ar;
    $('#aicpChips').innerHTML = chips.map((p, i) => `<button class="chip ${i === 4 ? 'chip-warn' : ''}" data-prompt="${escapeHtml(p)}">${escapeHtml(p)}</button>`).join('');
  }

  function bindEvents() {
    // Navigation
    $$('[data-route]').forEach(el => el.addEventListener('click', e => { e.preventDefault(); navigate(el.dataset.route); }));
    $$('[data-scroll]').forEach(el => el.addEventListener('click', e => { e.preventDefault(); scrollToSection(el.dataset.scroll); }));
    $('#mobileMenuToggle').addEventListener('click', () => {
      const open = $('#navMenu').classList.toggle('open');
      $('#mobileMenuToggle').setAttribute('aria-expanded', String(open));
    });
    $('#langToggle').addEventListener('click', () => { state.lang = state.lang === 'ar' ? 'en' : 'ar'; saveState(); applyLocale(); renderChips(); });
    $('#themeToggle').addEventListener('click', () => { state.theme = state.theme === 'dark' ? 'light' : 'dark'; saveState(); applyLocale(); });

    // Booking triggers
    ['#navBookBtn', '#heroCtaPrimary', '#summaryBookBtn', '#ctaBandBookBtn', '#portalBookBtn'].forEach(sel => {
      const el = $(sel); if (el) el.addEventListener('click', openBooking);
    });
    $('#heroCtaSecondary').addEventListener('click', () => scrollToSection('builder'));
    $('#bookingClose').addEventListener('click', closeBooking);
    $('#bookCancel1').addEventListener('click', closeBooking);
    $('#bookingModal').addEventListener('click', e => { if (e.target === $('#bookingModal')) closeBooking(); });
    $('#reportClose').addEventListener('click', () => { $('#reportModal').hidden = true; document.body.style.overflow = ''; });
    $('#reportModal').addEventListener('click', e => { if (e.target === $('#reportModal')) { $('#reportModal').hidden = true; document.body.style.overflow = ''; } });
    document.addEventListener('keydown', e => {
      if (e.key === 'Escape') {
        if (!$('#bookingModal').hidden) closeBooking();
        if (!$('#reportModal').hidden) { $('#reportModal').hidden = true; document.body.style.overflow = ''; }
      }
    });

    // Booking step controls
    $('#bookNext1').addEventListener('click', () => { if (validateStep1()) { state.booking.step = 2; updateBookingStep(); } });
    $('#bookBack2').addEventListener('click', () => { state.booking.step = 1; updateBookingStep(); });
    $('#bookNext2').addEventListener('click', () => { state.booking.step = 3; updateBookingStep(); });
    $('#bookBack3').addEventListener('click', () => { state.booking.step = 2; updateBookingStep(); });
    $('#bookSubmitBtn').addEventListener('click', submitBooking);
    $('#receiptCloseBtn').addEventListener('click', closeBooking);
    $('#receiptPortalBtn').addEventListener('click', () => { closeBooking(); state.portalAuth = true; saveState(); navigate('portal'); });

    // Calendar & slots delegation
    $('#calPrev').addEventListener('click', () => { calMonth--; if (calMonth < 0) { calMonth = 11; calYear--; } renderCalendar(); });
    $('#calNext').addEventListener('click', () => { calMonth++; if (calMonth > 11) { calMonth = 0; calYear++; } renderCalendar(); });
    $('#calGrid').addEventListener('click', e => {
      const btn = e.target.closest('.cal-day'); if (!btn || btn.disabled) return;
      state.booking.date = btn.dataset.date; state.booking.time = ''; renderCalendar(); saveState();
    });
    $('#slotsList').addEventListener('click', e => {
      const btn = e.target.closest('.slot-btn'); if (!btn) return;
      state.booking.time = btn.dataset.time; renderSlots(); saveState();
    });

    // Card formatting
    $('#cNumber').addEventListener('input', e => {
      e.target.value = e.target.value.replace(/\D/g, '').slice(0, 16).replace(/(\d{4})(?=\d)/g, '$1 ');
    });
    $('#cExp').addEventListener('input', e => {
      const d = e.target.value.replace(/\D/g, '').slice(0, 4);
      e.target.value = d.length > 2 ? d.slice(0, 2) + '/' + d.slice(2) : d;
    });
    $('#cCvc').addEventListener('input', e => { e.target.value = e.target.value.replace(/\D/g, '').slice(0, 4); });

    // Builder
    $('#billMonthly').addEventListener('click', () => { state.builder.billing = 'monthly'; saveState(); renderBuilder(); });
    $('#billAnnual').addEventListener('click', () => { state.builder.billing = 'annual'; saveState(); renderBuilder(); });
    $('#tiersGrid').addEventListener('click', e => {
      const card = e.target.closest('.tier-card'); if (!card) return;
      state.builder.tier = card.dataset.tier; saveState(); renderBuilder();
    });
    $('#addonsList').addEventListener('click', e => {
      const item = e.target.closest('.addon-item'); if (!item) return;
      const id = item.dataset.addon;
      const idx = state.builder.addons.indexOf(id);
      if (idx >= 0) state.builder.addons.splice(idx, 1); else state.builder.addons.push(id);
      saveState(); renderBuilder();
    });

    // Portal
    $('#portalLoginBtn').addEventListener('click', () => {
      state.portalAuth = true; saveState(); renderPortal(); toast(t('toast.login'), 'success');
    });
    $('#portalLogoutBtn').addEventListener('click', () => {
      state.portalAuth = false; saveState(); renderPortal(); toast(t('toast.logout'), 'info');
    });
    $('#reportsList').addEventListener('click', e => {
      const prev = e.target.closest('[data-report-preview]');
      const dl = e.target.closest('[data-report-download]');
      if (prev) showReportPreview(prev.dataset.reportPreview);
      if (dl) downloadReport(dl.dataset.reportDownload);
    });

    // Admin tabs & actions
    $$('.admin-tab').forEach(b => b.addEventListener('click', () => setAdminTab(b.dataset.adminTab)));
    $('#resetDemoBtn').addEventListener('click', () => {
      if (confirm(state.lang === 'ar' ? 'هل تريد إعادة ضبط جميع بيانات العرض والإصدارات؟' : 'Reset all demo data and content versions?')) resetDemoData();
    });
    $('#auditFilter').addEventListener('change', renderAudit);
    $('#versionsList').addEventListener('click', e => {
      const btn = e.target.closest('[data-rollback]'); if (btn) rollbackVersion(btn.dataset.rollback);
    });

    // AI Control Plane
    $('#aicpChips').addEventListener('click', e => {
      const chip = e.target.closest('.chip'); if (!chip) return;
      $('#aicpInput').value = chip.dataset.prompt;
      runAicpCommand(chip.dataset.prompt);
    });
    $('#aicpRunBtn').addEventListener('click', () => runAicpCommand($('#aicpInput').value));
    $('#aicpInput').addEventListener('keydown', e => { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') runAicpCommand($('#aicpInput').value); });
    $('#aicpApproveBtn').addEventListener('click', approveProposal);
    $('#aicpRejectBtn').addEventListener('click', rejectProposal);
  }

  function init() {
    // Restore booking form fields from state
    if (state.booking.company) $('#fCompany').value = state.booking.company;
    if (state.booking.email) $('#fEmail').value = state.booking.email;
    if (state.booking.size) $('#fSize').value = state.booking.size;
    if (state.booking.goal) $('#fGoal').value = state.booking.goal;
    $('#auditFilter').value = 'all';
    renderChips();
    bindEvents();
    applyLocale();
    setAdminTab(state.adminTab || 'leads');
    navigate(state.route || 'home');
    // Ensure hash links work on GitHub Pages subpaths
    if (location.hash) {
      const r = location.hash.slice(1);
      if (r === 'portal' || r === 'admin') navigate(r);
    }
  }
  document.addEventListener('DOMContentLoaded', init);
})();
