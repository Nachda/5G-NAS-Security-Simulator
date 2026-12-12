/* ============================================================================
   app.js - Rejoue le journal d'événements dans la scène 3D et remplit les panneaux.
   Le navigateur ne fait AUCUN calcul cryptographique : il affiche ce que le
   simulateur Python a écrit dans le journal.
   ============================================================================ */
(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const COL = Scene3D.COL;

  const ETAPES = [
    [1, 'Connexion radio'], [2, 'Demande reg.'], [3, 'SUCI déchiffré'], [4, 'Vecteur AV'],
    [5, 'Défi envoyé'], [6, 'L\'UE vérifie'], [7, 'Réponse de l\'UE'], [8, 'Réponse confirmée'], [9, 'Mode sécurisé NAS'],
    [10, 'K_gNB remise'], [11, 'Mode sécurisé radio'], [12, 'Reconfiguration'], [13, 'Reg. acceptée'], [14, 'Données'],
  ];
  const VISU = {
    S1: { atk: 'Espion (IMSI catcher)' }, S3: { gnbMal: true }, S4: { atk: 'Attaquant actif' }, S5: { atk: 'Attaquant actif' },
    S6: { atk: 'Attaquant actif' }, S7: { atk: 'Attaquant actif' }, S8: { atk: 'Faux gNB' }, S9: { ueMal: true },
    S10: { atk: 'Bruit du canal' }, S11: { atk: 'Espion N2 / N3', ou: 'tap' }, S12: { atk: 'Attaquant actif' }, S13: { atk: 'Attaquant actif' },
  };
  const ENTS = ['ue', 'gnb', 'amf', 'ausf', 'udm'];
  const CLES = [
    ['K', 'Clé secrète de l\'abonné (USIM / UDM), jamais transmise'], ['K_AUSF', 'Dérivée de CK‖IK par l\'AUSF et l\'UE'],
    ['K_SEAF', 'Clé d\'ancrage du réseau visité'], ['K_AMF', 'Base du contexte de sécurité NAS'],
    ['K_NASint', 'Intégrité du NAS (UE ↔ AMF)'], ['K_NASenc', 'Chiffrement du NAS (UE ↔ AMF)'],
    ['K_gNB', 'Racine de la sécurité radio (envoyée au gNB par N2)'], ['K_RRCint', 'Intégrité RRC'], ['K_RRCenc', 'Chiffrement RRC'],
    ['K_UPenc', 'Chiffrement des données utilisateur'],
  ];
  const NON_CONNUES = { gnb: ['K', 'K_AUSF', 'K_SEAF', 'K_AMF', 'K_NASint', 'K_NASenc'], amf: ['K', 'K_RRCint', 'K_RRCenc', 'K_UPenc'], ausf: ['K', 'K_AMF', 'K_NASint', 'K_NASenc', 'K_gNB', 'K_RRCint', 'K_RRCenc', 'K_UPenc'], udm: ['K_SEAF', 'K_AMF', 'K_NASint', 'K_NASenc', 'K_gNB', 'K_RRCint', 'K_RRCenc', 'K_UPenc'] };
  const NOEUDS = {
    ue: ['Le téléphone (UE)', 'Contient l\'USIM : l\'identité de l\'abonné (SUPI) et la clé secrète K. Il chiffre son identité avec la clé publique du réseau (SUCI), prouve qu\'il connaît K (5G-AKA, MILENAGE), puis dérive toutes les clés de session. K ne quitte jamais la carte.'],
    gnb: ['La station de base (gNodeB)', 'Elle parle à l\'UE par radio (RRC + PDCP) et au cœur par N2 (NGAP) et N3 (GTP-U), protégés par TLS 1.3 mutuel. Elle reçoit K_gNB de l\'AMF et en dérive les clés radio. Elle relaie le NAS sans le lire et ne connaît jamais K_NASint ni K_NASenc.'],
    amf: ['L\'AMF (cœur 5G)', 'Termine le NAS avec l\'UE et NGAP avec le gNB. Elle demande l\'authentification à l\'AUSF (N12), vérifie HRES*, dérive K_AMF, K_NASint/enc et K_gNB, puis commande le mode sécurisé.'],
    ausf: ['L\'AUSF', 'Serveur d\'authentification : demande un vecteur à l\'UDM (N13), vérifie la réponse RES* du téléphone, dérive K_AUSF puis K_SEAF. Ne connaît pas la clé K de l\'abonné.'],
    udm: ['L\'UDM', 'Base des abonnés. Sa fonction SIDF déchiffre le SUCI avec la clé privée du réseau, retrouve le SUPI et la clé K, et génère le vecteur d\'authentification (MILENAGE). C\'est le seul endroit du réseau où K existe.'],
    upf: ['L\'UPF (plan usager)', 'Reçoit les paquets GTP-U de l\'UE via le gNB (N3, TLS 1.3), reconstitue les fichiers envoyés et renvoie un accusé.'],
    tap: ['Le lien gNB ↔ cœur (N2 / N3)', 'Un point d\'écoute sur la liaison filaire. Sans protection, NGAP et les données utilisateur sont lisibles, K_gNB comprise. Avec TLS 1.3 mutuel, l\'espion ne voit que des enregistrements chiffrés. (En vrai, ce lien est protégé par IPsec.)'],
    canal: ['La liaison radio Uu', 'Un socket TCP local qui joue la radio. Tout le monde peut y lire et y écrire : c\'est le milieu hostile. Il ne protège rien ; ce sont les algorithmes 128-NIA2 et 128-NEA2 qui protègent les messages.'],
    atk: ['L\'attaquant', 'Il voit tous les octets de la liaison qu\'il surveille et peut les modifier, les rejouer, les supprimer ou se faire passer pour le réseau. Il ne connaît aucune clé.'],
  };
  const NOEUD_DE = e => ({ faux_gnb: 'gnb' }[e] || e);
  const LIEN_ID = { Uu: 'uu', N2: 'n2', N3: 'n3', N12: 'n12', N13: 'n13' };
  const LIEN_TXT = { N2: 'N2 · NGAP', N3: 'N3 · GTP-U', N12: 'N12 · HTTP', N13: 'N13 · HTTP' };

  const S = {
    infos: null, scen: [], sel: null, prot: {}, fichiers: { texte: 'message.txt', image: 'image_antenne.png' }, ber: 0.002,
    epoque: 0, file: [], boucle: false, pause: false, liberer: 0, reprise: null, instant: false, vitesse: 0.5, pas: true,
    enCours: false, es: null,
    msgs: new Map(), ordre: [], txMap: new Map(), outMap: new Map(), journal: [],
    etapes: new Set(), derniere: 0, cles: { ue: {}, gnb: {}, amf: {}, ausf: {}, udm: {} }, fichiersEv: {}, mesures: [], procs: {}, bilan: null, token: null, dernierRx: {}, dernierTap: {}, tls: {},
    run: null, onglet: 'message', courant: null, suivre: true, espion: false, nbRun: 0,
  };

  // ---------- utilitaires ----------------------------------------------------------------
  const octets = hex => (hex && hex.match(/../g)) ? hex.match(/../g).map(h => parseInt(h, 16)) : [];
  const hexe = o => o.map(b => b.toString(16).padStart(2, '0')).join('');
  const ascii = o => o.map(b => (b >= 32 && b < 127) ? String.fromCharCode(b) : '·').join('');
  function analyseLisible(hex) {
    const a = ascii(octets(hex));
    const m = a.match(/[ -~]{8,}/g);
    return m ? { lisible: true, extrait: m.sort((x, y) => y.length - x.length)[0].slice(0, 46) } : { lisible: false, extrait: '' };
  }
  const nomCourt = n => (n || '').replace('Authentication', 'Auth').replace('Security Mode', 'SMC').replace('Registration', 'Reg').replace('Information Transfer', 'Info').replace('Reconfiguration', 'Reconf').replace('Measurement Report', 'Meas').replace('Données : ', '').slice(0, 24);
  const raisonCourte = r => { const s = String(r || '').split(':')[0]; return s.length > 60 ? s.slice(0, 58) + '…' : s; };
  const sens2 = s => s === 'UL' ? 'UE → gNB' : 'gNB → UE';

  // ---------- chargement ---------------------------------------------------------------------
  async function charger() {
    S.infos = await (await fetch('/api/info', { cache: 'no-store' })).json();
    S.scen = S.infos.scenarios;
    if (S.infos.tls) { const t = $('#tls'); t.hidden = false; t.textContent = `Interface en ${S.infos.tls.version} · ${S.infos.tls.suite.replace('TLS_', '').replace(/_/g, ' ')}`; }
    listerScenarios();
    if (!S.sel) choisir('S0');
  }
  function listerScenarios() {
    $('#liste-scenarios').innerHTML = S.scen.map(s =>
      `<li><button data-id="${s.id}" aria-pressed="${S.sel === s.id}"><span class="sid">${s.id}</span>${esc(s.titre)}<span class="acteur">${esc(s.acteur)}</span></button></li>`).join('');
    document.querySelectorAll('#liste-scenarios button').forEach(b => b.onclick = () => choisir(b.dataset.id));
  }
  function choisir(id) {
    S.sel = id;
    const s = S.scen.find(x => x.id === id);
    S.prot = {};
    if (s.interrupteur) S.prot[s.interrupteur.flag] = id !== 'S13';
    listerScenarios();
    const d = $('#detail-scenario'); d.hidden = false;
    const txts = S.infos.fichiers.filter(f => f.endsWith('.txt')), imgs = S.infos.fichiers.filter(f => !f.endsWith('.txt'));
    let h = `<p>${esc(s.resume)}</p><dl><dt>Qui agit</dt><dd>${esc(s.acteur)}</dd><dt>Protection en jeu</dt><dd>${esc(s.protection)}</dd><dt>Résultat attendu</dt><dd>${esc(s.attendu)}</dd></dl>${s.regarder ? `<p class="regarder"><b>Que regarder :</b> ${esc(s.regarder)}</p>` : ''}`;
    if (s.interrupteur) {
      h += `<label class="interrupteur"><input type="checkbox" id="sw" ${S.prot[s.interrupteur.flag] ? 'checked' : ''}><span>${esc(s.interrupteur.libelle)} activé${id === 'S13' ? '<small>Décochée par défaut : c\'est la situation décrite dans le cahier des charges</small>' : '<small>Décochez pour voir l\'attaque réussir sans cette protection</small>'}</span></label>`;
    }
    if (s.options.includes('fichiers')) {
      h += `<div class="options"><label>Fichier texte<select id="f-texte">${txts.map(f => `<option ${f === S.fichiers.texte ? 'selected' : ''}>${esc(f)}</option>`).join('')}</select></label>
            <label>Image<select id="f-image">${imgs.map(f => `<option ${f === S.fichiers.image ? 'selected' : ''}>${esc(f)}</option>`).join('')}</select></label>
            <label>Ajouter un fichier (200 Ko max)<input type="file" id="f-up"></label></div>`;
    }
    if (s.options.includes('ber')) {
      h += `<div class="options"><label>Taux d'erreur binaire du canal<select id="f-ber">${[0.0005, 0.001, 0.002, 0.005, 0.01].map(v => `<option value="${v}" ${v === S.ber ? 'selected' : ''}>${v}</option>`).join('')}</select></label></div>`;
    }
    h += `<p style="margin-top:10px"><button class="lien" id="reset-sqn">Remettre les numéros de séquence à zéro</button></p>`;
    d.innerHTML = h;
    const sw = $('#sw'); if (sw) sw.onchange = () => { S.prot[s.interrupteur.flag] = sw.checked; };
    const ft = $('#f-texte'); if (ft) ft.onchange = () => S.fichiers.texte = ft.value;
    const fi = $('#f-image'); if (fi) fi.onchange = () => S.fichiers.image = fi.value;
    const fb = $('#f-ber'); if (fb) fb.onchange = () => S.ber = parseFloat(fb.value);
    const up = $('#f-up'); if (up) up.onchange = async () => {
      const f = up.files[0]; if (!f) return;
      const r = await fetch('/api/upload?nom=' + encodeURIComponent(f.name), { method: 'POST', body: await f.arrayBuffer() });
      if (r.ok) { S.infos = await (await fetch('/api/info')).json(); if (f.name.endsWith('.txt')) S.fichiers.texte = f.name; else S.fichiers.image = f.name; choisir(S.sel); }
      else alert('Fichier refusé : ' + (await r.json()).erreur);
    };
    $('#reset-sqn').onclick = async () => { await fetch('/api/reset', { method: 'POST' }); $('#reset-sqn').textContent = 'Numéros remis à zéro'; };
  }

  // ---------- lancement -----------------------------------------------------------------------
  function reinitialiserTout() {
    S.epoque++; S.file = []; S.boucle = false; S.pause = false; S.liberer = 0; S.instant = false; S.gele = false; S.attend = false; S.degel = null; Scene3D.geler(false);
    if (S.reprise) { S.reprise(); S.reprise = null; }
    S.msgs.clear(); S.ordre = []; S.txMap.clear(); S.outMap.clear(); S.journal = [];
    S.etapes = new Set(); S.derniere = 0; S.cles = { ue: {}, gnb: {}, amf: {}, ausf: {}, udm: {} }; S.fichiersEv = {}; S.mesures = []; S.procs = {}; S.bilan = null; S.dernierRx = {}; S.dernierTap = {}; S.tls = {};
    S.courant = null; S.nbRun = 0; S.run = null;
    Scene3D.nettoyer(); Scene3D.reinitialiserLiens(); Scene3D.reglerVitesse(S.vitesse, false);
    $('#bilan').hidden = true; $('#bandeau-run').hidden = true; $('#pile-hud').hidden = true;
    dessinerEtapes(); rendre();
  }
  async function lancer() {
    if (S.enCours) return;
    reinitialiserTout();
    $('#vide').classList.add('cache');
    const params = { protections: { ...S.prot }, fichier_texte: S.fichiers.texte, fichier_image: S.fichiers.image, ber: S.ber };
    const r = await fetch('/api/run', { method: 'POST', body: JSON.stringify({ scenario: S.sel, params }) });
    const j = await r.json();
    if (!r.ok) { alert(j.erreur || 'Erreur'); return; }
    S.enCours = true; S.pause = S.pas; S.token = j.token; majBoutons();
    const v = VISU[S.sel] || {};
    Scene3D.attaquant(!!v.atk, v.atk, v.ou || 'canal'); Scene3D.etatNoeud('gnb', !!v.gnbMal); Scene3D.etatNoeud('ue', !!v.ueMal);
    if (v.atk) { const vv = v.ou === 'tap' ? 'ensemble' : 'espion'; Scene3D.vue(vv); marquerVue(vv); } else { Scene3D.vue('ensemble'); marquerVue('ensemble'); }
    const es = new EventSource('/api/stream?token=' + j.token); S.es = es;
    const ep = S.epoque;
    es.onmessage = m => { if (ep !== S.epoque) return es.close(); const ev = JSON.parse(m.data); pousser(ev); if (ev.kind === 'termine') es.close(); };
    es.onerror = () => es.close();
  }
  function majBoutons() {
    $('#btn-lancer').disabled = S.enCours;
    $('#btn-pause').disabled = !S.enCours; $('#btn-suivant').disabled = !S.enCours || !S.attend; $('#btn-fin').disabled = !S.enCours;
    $('#btn-pause').textContent = S.gele ? 'Reprendre' : 'Pause';
    $('#btn-suivant').classList.toggle('attention', !!S.attend);
    const bd = $('#bandeau-run');
    if (S.enCours && S.attend) { bd.hidden = false; bd.textContent = 'Pas à pas : cliquez sur « Message suivant »'; }
    else if (S.enCours && S.run) bd.textContent = S.run;
  }

  // ---------- file d'événements et lecture ----------------------------------------------------
  function pousser(ev) { S.file.push(ev); if (!S.boucle) consommer(); }
  async function consommer() {
    S.boucle = true; const ep = S.epoque;
    while (S.file.length && ep === S.epoque) {
      const ev = S.file.shift();
      while (S.gele && !S.instant) { await new Promise(r => { S.degel = r; }); if (ep !== S.epoque) return; }
      if (ev.kind === 'wire' && S.pause) {
        if (S.liberer > 0) S.liberer--;
        else { S.attend = true; majBoutons(); await new Promise(r => { S.reprise = r; }); S.attend = false; majBoutons(); if (ep !== S.epoque) return; }
      }
      try { await jouer(ev, ep); } catch (e) { console.error(e); }
    }
    if (ep === S.epoque) S.boucle = false;
  }
  const attendre = ms => Scene3D.attente(ms);

  async function jouer(ev, ep) {
    if (ev.ent !== 'sim' && ev.run && ev.run !== S.run && ev.kind !== 'termine') evRun(ev.run);
    else if (ev.ent === 'ue' && ev.kind === 'tx' && ev.nom === 'RRCSetupRequest' && S.vuSetup) evRun(S.run);
    if (ev.ent === 'ue' && ev.kind === 'tx' && ev.nom === 'RRCSetupRequest') S.vuSetup = true;
    switch (ev.kind) {
      case 'scenario': return;
      case 'etape': return evEtape(ev);
      case 'tx': return evTx(ev, ep);
      case 'wire': return ev.ent === 'tap' ? evTap(ev) : evWire(ev, ep);
      case 'rx': return evRx(ev, ep);
      case 'sbi': return evSbi(ev, ep);
      case 'tls': return evTls(ev);
      case 'cle': { const e = S.cles[ev.ent]; if (e) e[ev.nom.replace(/ \(.*\)/, '')] = ev.fp; if (S.onglet === 'cles') rendre(); return; }
      case 'fichier': {
        const f = S.fichiersEv[ev.nom] = S.fichiersEv[ev.nom] || {};
        f[ev.role] = Object.assign({ nn: String(S.nbRun).padStart(2, '0'), v: Date.now() }, ev);
        if (S.onglet === 'fichiers') rendre(); return;
      }
      case 'espion': return evEspion(ev);
      case 'info': return evInfo(ev);
      case 'mesure': S.mesures.push(ev); if (S.onglet === 'mesures') rendre(); return;
      case 'proc': S.procs[ev.ent] = ev; if (S.onglet === 'mesures') rendre(); return;
      case 'fin': return evFin(ev);
      case 'termine': S.enCours = false; S.pause = false; S.gele = false; S.attend = false; Scene3D.geler(false); Scene3D.reglerVitesse(S.vitesse, false); majBoutons(); rendre(); return;
    }
  }

  function evRun(label) {
    S.nbRun++; S.vuSetup = false;
    S.run = label; S.etapes = new Set(); S.derniere = 0; S.cles = { ue: {}, gnb: {}, amf: {}, ausf: {}, udm: {} };
    S.fichiersEv = {}; S.dernierRx = {}; S.dernierTap = {}; S.tls = {};
    Scene3D.nettoyer(); Scene3D.reinitialiserLiens();
    const v = VISU[S.sel] || {};
    Scene3D.attaquant(!!v.atk, v.atk, v.ou || 'canal'); Scene3D.etatNoeud('gnb', !!v.gnbMal); Scene3D.etatNoeud('ue', !!v.ueMal);
    S.journal.push({ type: 'sep', label });
    const b = $('#bandeau-run'); b.hidden = false; b.textContent = label;
    dessinerEtapes(); rendre();
  }
  function evEtape(ev) {
    S.etapes.add(ev.n); S.derniere = ev.n; dessinerEtapes();
  }
  function dessinerEtapes() {
    $('#etapes').innerHTML = ETAPES.map(([n, t]) => `<div class="etape ${S.etapes.has(n) ? 'fait' : ''} ${S.derniere === n ? 'courante' : ''}" data-n="${n}" title="${esc(t)}">${esc(t)}</div>`).join('');
  }

  async function attendreGate(ep) {          // pas à pas : on bloque avant chaque message important
    if (!S.pause) return;
    if (S.liberer > 0) { S.liberer--; return; }
    S.attend = true; majBoutons(); await new Promise(r => { S.reprise = r; }); S.attend = false; majBoutons();
  }
  function enregistrer(m) { S.msgs.set(m.mid, m); S.ordre.push(m.mid); S.journal.push({ type: 'msg', mid: m.mid }); if (S.suivre) S.courant = m.mid; afficherPile(m); rendre(); }
  function lierSortie(m, h) { if (h) S.outMap.set(h, m); }
  const trouverMsg = ev => (ev.h && S.outMap.get(ev.h)) || null;

  // émission : sur N2/N3 on anime tout de suite (tap au milieu) ; sur Uu on attend le passage par le canal
  async function evTx(ev, ep) {
    S.txMap.set(ev.h, ev);
    if (ev.liaison !== 'Uu') {
      await attendreGate(); if (ep !== S.epoque) return;
      const m = { mid: 'm' + ev.h + S.ordre.length, liaison: ev.liaison, sens: ev.sens, nom: ev.nom, couche: ev.liaison, tx: ev, wire: null, rx: [], interne: ev.interne, run: S.run, hexSortie: null };
      S.txMap.set(ev.h, ev); lierSortie(m, ev.h); enregistrer(m);
      const [de, vers] = { 'gnb->amf': ['gnb', 'amf'], 'amf->gnb': ['amf', 'gnb'], 'gnb->upf': ['gnb', 'upf'], 'upf->gnb': ['upf', 'gnb'] }[ev.sens] || ['gnb', 'amf'];
      const pk = Scene3D.creerPaquet({ depart: de, couche: ev.liaison === 'N3' ? 'DRB' : 'NGAP', integrite: false, chiffrement: true, label: nomCourt(ev.nom), petit: ev.liaison === 'N3' });
      await Scene3D.aller(pk, 'tap', 360); if (ep !== S.epoque) return;
      await Scene3D.aller(pk, vers, 360); if (ep !== S.epoque) return;
      Scene3D.dissoudre(pk);
    }
  }

  async function evTap(ev) {
    S.dernierTap[ev.liaison] = ev;
    const ch = ev.tls ? 'chiffré' : 'LISIBLE';
    if (S.sel === 'S11' || !ev.tls) Scene3D.anneau('tap', ev.tls ? COL.ok : COL.clair, 1);
    const mm = [...S.ordre].reverse().map(k => S.msgs.get(k)).find(m => m && m.liaison === ev.liaison && !m.espion);
    if (mm) mm.espion = ev;
  }

  async function evSbi(ev, ep) {
    const de = ev.de.toLowerCase(), vers = ev.vers.toLowerCase();
    const req = ev.sens === 'req';
    const nom = req ? `${ev.methode} ${ev.chemin}` : `Réponse ${ev.statut}`;
    const m = { mid: `sbi${S.ordre.length}`, liaison: ev.liaison, sens: ev.sens, nom, couche: 'SBI', sbi: ev, tx: null, wire: null, rx: [], run: S.run };
    enregistrer(m);
    const pk = Scene3D.creerPaquet({ depart: de, couche: 'SBI', integrite: false, chiffrement: true, label: (req ? 'Requête ' : 'Réponse ') + ev.liaison, petit: true });
    await Scene3D.aller(pk, vers, 420); if (ep !== S.epoque) return; Scene3D.dissoudre(pk);
  }
  function evTls(ev) {
    const id = LIEN_ID[ev.liaison]; if (!id) return;
    if (ev.ok && ev.version) {
      S.tls[ev.liaison] = ev;
      Scene3D.lien(id, `${LIEN_TXT[ev.liaison] || ev.liaison} + ${ev.version.replace('TLSv', 'TLS ')}`, 'ok');
    } else if (!ev.ok) {
      Scene3D.lien(id, `${ev.liaison} · TLS refusé`, 'ko');
      Scene3D.bulle(NOEUD_DE(ev.ent), 'Connexion TLS refusée : ' + raisonCourte(ev.raison), '#d62839', 3000);
    }
    S.journal.push({ type: 'note', niveau: ev.ok ? 'ok' : 'ko', texte: ev.ok ? `${ev.ent.toUpperCase()} : TLS ${ev.liaison} établi (${ev.version}, ${String(ev.suite).replace('TLS_', '')}, ${ev.duree_ms ?? '?'} ms)` : `${ev.ent.toUpperCase()} : TLS ${ev.liaison} refusé (${ev.raison || ''})` });
    rendre();
  }

  function protDe(info) { return { integrite: !!(info && info.integrite), chiffrement: !!(info && info.chiffrement) }; }

  async function evWire(ev, ep) {
    const tx = S.txMap.get(ev.h_in);
    const info = tx ? tx.info : null;
    const injecte = !tx || tx.ent === 'faux_gnb';
    await attendreGate(); if (ep !== S.epoque) return;
    const nom = tx ? tx.nom : 'Trame forgée';
    const base = { liaison: 'Uu', sens: ev.sens, nom, couche: 'Uu', tx, wire: ev, rx: [], interne: tx && tx.interne, injecte, copie: false, run: S.run };
    const mids = [];
    const principal = Object.assign({}, base, { mid: `u${S.ordre.length}`, hexSortie: ev.sorties[0] ? ev.sorties[0].hex : null });
    enregistrer(principal);
    ev.sorties.forEach((so, i) => {
      let m = principal;
      if (i > 0 || so.copie) { m = Object.assign({}, base, { mid: `u${S.ordre.length}c`, copie: true, nom: nom + ' (copie rejouée)', rx: [], hexSortie: so.hex }); S.msgs.set(m.mid, m); S.ordre.push(m.mid); S.journal.push({ type: 'msg', mid: m.mid }); }
      S.outMap.set(so.h, m);
    });
    rendre();

    const drb = ev.lcid === 4;
    const dur = drb ? 320 : 520;
    const depart = injecte ? 'atk' : (ev.sens === 'UL' ? 'ue' : 'gnb');
    const dest = ev.sens === 'UL' ? 'gnb' : 'ue';
    const p = protDe(info);
    const couche = drb ? 'DRB' : (tx && tx.interne ? 'NAS' : 'RRC');
    const pk = Scene3D.creerPaquet({ depart, couche, integrite: p.integrite, chiffrement: p.chiffrement, label: nomCourt(nom), petit: drb });
    if (injecte && !ev.sorties.length) { Scene3D.dissoudre(pk); return; }
    if (injecte) Scene3D.teinter(pk, COL.clair);
    await Scene3D.aller(pk, 'canal', injecte ? 500 : dur); if (ep !== S.epoque) return;
    const lecture = analyseLisible(ev.sorties[0] ? ev.sorties[0].hex : '');
    const v = VISU[S.sel] || {};
    if (v.atk && !v.ou) {
      Scene3D.teinte('atk', COL.clair, 700);
      if (lecture.lisible) Scene3D.bulle('atk', `Je lis : « ${lecture.extrait} »`, '#d62839', 2200);
      else if (!drb || S.sel !== 'S10') Scene3D.bulle('atk', 'Octets illisibles', '#4b5b70', 1100);
    }
    for (const a of ev.actions || []) {
      Scene3D.teinter(pk, COL.clair); Scene3D.anneau('canal', COL.clair, 1.2);
      Scene3D.bulle('canal', a.detail, '#d62839', 2600); await attendre(700);
    }
    if (!ev.sorties.length) { Scene3D.dissoudre(pk, COL.gris); return; }
    await Scene3D.aller(pk, dest, dur); if (ep !== S.epoque) return;
    Scene3D.dissoudre(pk);
    for (let i = 1; i < ev.sorties.length; i++) {
      const c = Scene3D.creerPaquet({ depart: 'canal', couche, integrite: p.integrite, chiffrement: p.chiffrement, label: 'copie', petit: drb });
      Scene3D.teinter(c, COL.clair);
      await Scene3D.aller(c, dest, dur); Scene3D.dissoudre(c);
    }
  }

  function afficherPile(m) {
    const h = $('#pile-hud'); h.hidden = false;
    const l = pileCouches(m);
    h.innerHTML = `<div class="chaine">${l.map(c => `<div class="maillon">${esc(c.nom)}<small>${esc(c.prot)}</small></div>`).join('')}</div>`;
  }
  function protTexte(info) {
    if (!info) return '';
    const t = [];
    if (info.integrite) t.push(`intégrité 128-NIA${info.nia}`);
    if (info.chiffrement) t.push(`chiffrement 128-NEA${info.nea}`);
    return t.length ? t.join(' + ') : 'aucune protection';
  }
  function pileCouches(m) {
    const info = m.tx ? m.tx.info : null;
    const L = [];
    if (m.couche === 'SBI') {
      const t = m.sbi.tls || {};
      L.push({ nom: 'JSON', prot: 'corps de la requête (SUCI, vecteur, RES*…)', cl: 'nas', role: '' });
      L.push({ nom: 'HTTP/1.1', prot: m.sbi.sens === 'req' ? `${m.sbi.methode} ${m.sbi.chemin}`.slice(0, 40) : `statut ${m.sbi.statut}`, cl: 'rrc', role: m.sbi.liaison });
      L.push({ nom: 'TLS 1.3 mutuel', prot: `${t.version || ''} ${String(t.suite || '').replace('TLS_', '')}`, cl: 'pdcp', role: 'certificats des deux côtés' });
      L.push({ nom: 'TCP', prot: 'réseau du cœur', cl: 'canal', role: '' });
      return L;
    }
    if (m.liaison === 'N2' || m.liaison === 'N3') {
      const tls = (S.tls[m.liaison] ? S.tls[m.liaison].version.replace('TLSv', 'TLS ') : 'sans TLS');
      L.push(m.liaison === 'N2' ? { nom: 'NGAP', prot: 'procédures gNB ↔ AMF (K_gNB, NAS transporté)', cl: 'rrc', role: '' } : { nom: 'GTP-U', prot: 'tunnel TEID, données utilisateur', cl: 'drb', role: '' });
      L.push({ nom: tls, prot: S.tls[m.liaison] ? 'chiffré + authentifié' : 'aucune protection', cl: 'pdcp', role: '' });
      L.push({ nom: 'TCP', prot: 'liaison filaire (IPsec en vrai)', cl: 'canal', role: '' });
      return L;
    }
    const drb = m.wire && m.wire.lcid === 4;
    if (!drb && m.interne) L.push({ nom: 'NAS', prot: protTexte(m.interne.info) + ' (clés NAS)', cl: 'nas', role: 'de bout en bout UE ↔ AMF, opaque pour le gNB' });
    else if (!drb && m.tx && /Authentication|Registration|Security Mode/.test(m.nom) && !m.tx.interne) L.push({ nom: 'NAS', prot: info ? protTexte(info) : 'message forgé', cl: m.injecte ? 'claire' : 'nas', role: '' });
    if (drb) L.push({ nom: 'Données', prot: 'texte, image', cl: 'drb', role: 'utilisateur' });
    else L.push({ nom: 'RRC', prot: 'signalisation radio', cl: 'rrc', role: 'UE ↔ gNB' });
    L.push({ nom: 'PDCP', prot: info ? protTexte(info) + (drb ? ' (clé UP)' : ' (clés RRC)') : 'pas encore de sécurité AS', cl: 'pdcp', role: '' });
    L.push({ nom: 'Radio simulée', prot: 'socket TCP local', cl: 'canal', role: 'RLC, MAC, PHY remplacés' });
    return L;
  }
  function poupeeHtml(m) {
    const L = pileCouches(m).reverse();   // du plus externe (radio) au plus interne
    let h = '';
    L.forEach(c => { h += `<div class="couche ${c.cl}"><span class="nom">${esc(c.nom)}<small>${esc(c.prot)}${c.role ? ' · ' + esc(c.role) : ''}</small></span>`; });
    h += '</div>'.repeat(L.length);
    return `<div class="poupee">${h}</div>`;
  }

  async function evRx(ev, ep) {
    let m = trouverMsg(ev);
    if (!m && ev.interne) m = S.dernierRx[ev.ent];
    if (m) { m.rx.push(ev); if (ev.h) S.dernierRx[ev.ent] = m; }
    const noeud = NOEUD_DE(ev.ent);
    if (ev.verdict === 'rejet') {
      Scene3D.anneau(noeud, COL.clair, 1.3); Scene3D.secouer(noeud); Scene3D.teinte(noeud, COL.clair, 1200);
      Scene3D.bulle(noeud, 'Rejeté : ' + raisonCourte(ev.raison), '#d62839', 2800);
      rendre(); await attendre(900);
    } else if (ev.verdict === 'ok') {
      Scene3D.anneau(noeud, COL.ok, 1); rendre(); await attendre(ev.liaison === 'Uu' ? 260 : 120);
    } else { rendre(); }
  }
  async function evEspion(ev) {
    S.journal.push({ type: 'note', niveau: ev.lisible ? 'attaque' : 'info', texte: 'Espion : ' + ev.texte });
    if (ev.liaison === 'N2' || ev.liaison === 'N3') {
      if (ev.lisible) { Scene3D.teinte('atk', COL.clair, 700); Scene3D.bulle('atk', ev.texte.slice(0, 90), '#d62839', 3000); }
      const mm = [...S.ordre].reverse().map(k => S.msgs.get(k)).find(m => m && m.liaison === ev.liaison);
      if (mm) mm.espionTexte = ev.texte;
    } else Scene3D.bulle('atk', ev.texte, ev.lisible ? '#d62839' : '#4b5b70', 2600);
    rendre(); await attendre(ev.lisible ? 500 : 150);
  }
  async function evInfo(ev) {
    S.journal.push({ type: 'note', niveau: ev.niveau, texte: ev.texte });
    const noeud = NOEUD_DE(ev.ent);
    if (ev.niveau === 'attaque' || ev.niveau === 'ko') {
      Scene3D.bulle(noeud, ev.texte.length > 90 ? ev.texte.slice(0, 88) + '…' : ev.texte, '#d62839', 3000);
      if (ev.niveau === 'ko') { const n = S.derniere + 1; document.querySelector(`.etape[data-n="${n}"]`)?.classList.add('echec'); }
    }
    rendre(); await attendre(ev.niveau === 'ok' ? 60 : 450);
  }
  function evFin(ev) {
    S.bilan = ev.bilan;
    const b = ev.bilan, el = $('#bilan'); el.hidden = false;
    const cls = b.sans_protection ? 'sans' : (b.conforme ? 'ok' : 'ecart');
    const titre = b.sans_protection ? 'Protection désactivée : l\'attaque réussit' : (b.conforme ? 'Protection efficace' : 'Écart avec le résultat attendu');
    el.className = 'bilan ' + cls;
    el.innerHTML = `<b>${titre}</b><p><span class="sous">Attendu : </span>${esc(b.attendu)}</p><p><span class="sous">Observé : </span>${esc(b.observe)}</p>`;
    el.scrollIntoView({ block: 'nearest' });
  }

  // ---------- panneaux de droite -----------------------------------------------------------------
  function rendre() {
    const p = $('#panneau');
    const f = { message: panneauMessage, journal: panneauJournal, cles: panneauCles, fichiers: panneauFichiers, mesures: panneauMesures, noeud: panneauNoeud }[S.onglet];
    const haut = p.scrollTop;
    p.innerHTML = f();
    if (S.onglet !== 'journal') p.scrollTop = haut; else if (S.suivre) p.scrollTop = p.scrollHeight;
    lierPanneau();
  }
  function lierPanneau() {
    document.querySelectorAll('.j-ligne').forEach(tr => tr.onclick = () => { S.courant = tr.dataset.mid; S.suivre = false; $('#suivre').checked = false; basculer('message'); });
    document.querySelectorAll('[data-voir-tout]').forEach(b => b.onclick = () => { S.toutHex = !S.toutHex; rendre(); });
    document.querySelectorAll('canvas[data-octets]').forEach(c => dessinerOctets(c, octets(c.dataset.octets)));
  }
  function basculer(nom) {
    S.onglet = nom;
    document.querySelectorAll('.onglets button').forEach(b => b.classList.toggle('actif', b.dataset.onglet === nom));
    rendre();
  }

  function puce(txt, cl) { return `<span class="puce ${cl}">${esc(txt)}</span>`; }
  function puces(m) {
    const info = m.tx ? m.tx.info : null; const out = [];
    if (!info) return puce('contenu forgé par l\'attaquant', 'clair');
    out.push(info.chiffrement ? puce(`chiffré (128-NEA${info.nea})`, 'chiffre') : puce('contenu lisible', 'clair'));
    out.push(info.integrite ? puce(`intégrité (128-NIA${info.nia})`, 'integrite') : puce('non authentifié', 'clair'));
    if (info.count != null) out.push(puce(`COUNT ${info.count}`, ''));
    return out.join('');
  }
  function hexColore(hex, champs, chiffre, ref) {
    const o = octets(hex), r = ref ? octets(ref) : null;
    let i = 0, h = '';
    const classes = { Type: 'f-type', COUNT: 'f-count', 'Données': chiffre ? 'f-donnees-c' : 'f-donnees-l', 'MAC-I': 'f-mac', Corps: 'f-corps' };
    const limite = S.toutHex ? Infinity : 96;
    let affiche = 0;
    for (const [nom, len] of champs) {
      let seg = '';
      for (let k = 0; k < len && i < o.length; k++, i++) {
        if (affiche < limite) { const d = r && r[i] !== o[i]; seg += `<span class="${d ? 'diff' : ''}">${o[i].toString(16).padStart(2, '0')}</span> `; affiche++; }
      }
      h += `<span class="${classes[nom] || ''}" title="${esc(nom)} (${len} o)">${seg}</span>`;
    }
    if (o.length > affiche) h += `<span class="sous">… ${o.length} octets au total <button class="lien" data-voir-tout>${S.toutHex ? 'réduire' : 'tout afficher'}</button></span>`;
    return `<div class="hex">${h}</div>`;
  }
  function legendeHex(info) {
    const ch = info && info.chiffrement;
    return `<div class="hex-leg"><span><i style="background:#e3e8ee"></i>Type</span><span><i style="background:#d8e3f4"></i>COUNT</span><span><i style="background:${ch ? '#cdeceb' : '#f7d5d9'}"></i>Données ${ch ? '(chiffrées)' : '(en clair)'}</span><span><i style="background:#f8e4b8"></i>MAC-I</span></div>`;
  }

  function panneauMessageCoeur(m) {
    const r0 = m.tx || null;
    if (m.sbi) {
      const e = m.sbi, t = e.tls || {};
      let h = `<h3>${esc(m.nom)}</h3><div class="sous">${esc(e.de)} → ${esc(e.vers)} · interface ${esc(e.liaison)} (SBI)</div>`;
      h += `<div class="puces">${puce('chiffré (TLS 1.3)', 'chiffre')}${puce('authentification mutuelle (certificats)', 'integrite')}</div>`;
      h += `<h4>Piles de protocoles traversées</h4>${poupeeHtml(m)}`;
      h += `<h4>Contenu JSON</h4><pre class="json">${esc(typeof e.corps === 'string' ? e.corps : JSON.stringify(e.corps, null, 1))}</pre>`;
      h += `<p class="sous">TLS : ${esc(t.version || '')} · ${esc(String(t.suite || '').replace('TLS_', ''))} · pair : ${esc(t.pair || '')}</p>`;
      h += `<p class="sous">Un espion sur ce lien ne voit que des enregistrements TLS 1.3 chiffrés. Le pair est identifié par son certificat.</p>`;
      return h;
    }
    const tls = S.tls[m.liaison];
    let h = `<h3>${esc(m.nom)}</h3><div class="sous">${esc(m.sens.replace('->', ' → ').replace('amf', 'AMF').replace('gnb', 'gNB').replace('upf', 'UPF'))} · interface ${esc(m.liaison)} (${m.liaison === 'N2' ? 'NGAP' : 'GTP-U'}) · ${r0.taille} octets</div>`;
    h += `<div class="puces">${tls ? puce(`chiffré (${tls.version.replace('TLSv', 'TLS ')})`, 'chiffre') + puce('authentification mutuelle', 'integrite') : puce('aucune protection : lisible par tous', 'clair')}</div>`;
    h += `<h4>Piles de protocoles traversées</h4>${poupeeHtml(m)}`;
    if (r0.clair_len) h += `<p class="sous">Contenu utile : ${r0.clair_len} octets (le reste est l'en-tête GTP-U).</p>`;
    h += `<h4>Ce que voit un espion sur ${m.liaison}</h4>`;
    if (m.espionTexte) h += `<p class="${m.espion && !m.espion.tls ? 'lisible' : ''}">${esc(m.espionTexte)}</p>`;
    else if (m.espion) h += `<p>${m.espion.tls ? 'Enregistrements TLS 1.3 chiffrés : rien de lisible.' : '<span class="lisible">Octets en clair, lisibles.</span>'}</p>`;
    else h += `<p class="sous">Aucun point d'écoute actif sur cette liaison dans ce scénario.</p>`;
    h += `<h4>Réception</h4>`;
    if (!m.rx.length) h += `<p class="sous">En attente de la réception…</p>`;
    m.rx.forEach(r => {
      const lieu = { gnb: 'par le gNB', amf: 'par l\'AMF', upf: 'par l\'UPF' }[r.ent] || '';
      h += `<div class="verdict ${r.verdict}"><b>${r.verdict === 'ok' ? 'Accepté' : r.verdict === 'rejet' ? 'Rejeté' : 'Relayé'} ${lieu}</b>${r.raison ? '<br>' + esc(r.raison) : ''}${r.note ? '<br><span class="sous">' + esc(r.note) + '</span>' : ''}</div>`;
    });
    return h;
  }

  function panneauMessage() {
    const m = S.msgs.get(S.courant);
    if (!m) return `<p class="vide-p">Aucun message pour l'instant. Lancez un scénario : chaque message envoyé apparaît ici, décortiqué octet par octet. Cliquez sur un nœud de la scène (téléphone, station, radio, AMF, AUSF, UDM, UPF) pour savoir ce qu'il fait.</p>`;
    const info = m.tx ? m.tx.info : null;
    const hexTx = m.tx ? m.tx.pdu_hex : null;
    if (m.liaison !== 'Uu') return panneauMessageCoeur(m);
    const hexWire = m.hexSortie || (m.wire.sorties[0] ? m.wire.sorties[0].hex : '');
    const champs = (info && info.champs) ? info.champs : [['Type', 1], ['Corps', Math.max(0, octets(hexWire).length - 1)]];
    let h = `<h3>${esc(m.nom)}</h3><div class="sous">${m.injecte ? (m.tx && m.tx.ent === 'faux_gnb' ? 'Faux gNB → UE' : 'Attaquant → UE') : sens2(m.sens)} · interface Uu${m.interne ? ' · transporte un message NAS : ' + esc(m.interne.nom) : ''}</div>`;
    h += `<div class="puces">${puces(m)}</div>`;
    h += `<h4>Piles de protocoles traversées</h4>${poupeeHtml(m)}`;
    if (hexTx) {
      h += `<h4>Anatomie du paquet émis</h4>${hexColore(hexTx, champs, info && info.chiffrement)}${legendeHex(info)}`;
      if (m.tx.clair_hex && info && (info.chiffrement || info.integrite)) {
        h += `<p class="sous" style="margin-top:8px">Contenu avant protection : ${m.tx.clair_txt ? '« ' + esc(m.tx.clair_txt) + (m.tx.clair_len > 48 ? '…' : '') + ' »' : '<span class="mono">' + esc(m.tx.clair_hex.slice(0, 48)) + '</span>'} (${m.tx.clair_len} o)</p>`;
      }
    } else {
      h += `<h4>Paquet forgé par l'attaquant</h4>${hexColore(hexWire, champs, false)}`;
    }
    const lect = analyseLisible(hexWire);
    const actions = m.wire.actions || [];
    h += `<h4>Ce que voit un espion sur la radio</h4>`;
    h += hexColore(hexWire, champs, info && info.chiffrement, hexTx && m.hexSortie ? hexTx : null);
    h += `<div class="ascii">${esc(ascii(octets(hexWire).slice(0, 64)))}</div>`;
    h += `<p style="margin-top:6px">${lect.lisible ? `<span class="lisible">Une partie est lisible : « ${esc(lect.extrait)} »</span>` : 'Rien de lisible : une suite d\'octets sans structure.'}</p>`;
    if (actions.length) h += `<p class="verdict rejet" style="margin-top:8px"><b>Le canal agit :</b> ${actions.map(a => esc(a.detail)).join(' ; ')}${m.hexSortie && hexTx && m.hexSortie !== hexTx ? '<br><span class="sous">Les octets modifiés sont en rouge ci-dessus.</span>' : ''}</p>`;
    h += protectionsAppliquees(m, info);
    h += `<h4>Réception</h4>`;
    if (!m.rx.length) h += `<p class="sous">${m.wire.sorties.length ? 'En attente de la réception…' : 'Le message n\'arrive jamais : il a été supprimé ou intercepté.'}</p>`;
    m.rx.forEach(r => {
      const titre = r.verdict === 'ok' ? 'Accepté' : r.verdict === 'rejet' ? 'Rejeté' : 'Relayé';
      const lieu = { ue: 'par l\'UE', gnb: 'par le gNB', amf: 'par l\'AMF', upf: 'par l\'UPF', faux_gnb: 'par le faux gNB' }[r.ent] || '';
      let c = '';
      if (r.mac_recu) {
        const egal = r.mac_calc && r.mac_recu === r.mac_calc;
        c += `<div class="comp">MAC-I reçu : ${esc(r.mac_recu)}<br>MAC-I calculé : <span class="${egal ? 'egal' : (r.mac_calc.startsWith('(') ? '' : 'diff-c')}">${esc(r.mac_calc)}</span></div>`;
      }
      if (r.count != null) c += `<div class="comp">COUNT reçu : ${r.count} · dernier accepté : ${r.dernier_count < 0 ? 'aucun' : r.dernier_count}</div>`;
      h += `<div class="verdict ${r.verdict}"><b>${titre} ${lieu}</b>${r.interne ? ' <span class="sous">(message NAS à l\'intérieur)</span>' : ''}${r.raison ? '<br>' + esc(r.raison) : ''}${r.note ? '<br><span class="sous">' + esc(r.note) + '</span>' : ''}${c}${r.clair_hex ? `<div class="comp">Contenu déchiffré : ${r.clair_txt ? '« ' + esc(r.clair_txt) + ' »' : esc(r.clair_hex.slice(0, 40))} (${r.clair_len} o)</div>` : ''}</div>`;
    });
    if (info && (info.dur_enc_ms != null)) h += `<p class="sous">Temps de calcul à l'émission : chiffrement ${info.dur_enc_ms.toFixed(2)} ms, MAC-I ${info.dur_mac_ms.toFixed(2)} ms</p>`;
    return h;
  }


  // Liste de contrôle : quelles protections ont réellement été appliquées / vérifiées pour CE message
  function protectionsAppliquees(m, info) {
    if (!info) return '';
    const ligne = (ok, txt) => `<li class="${ok === true ? 'ok' : ok === false ? 'ko' : 'att'}"><span class="coche">${ok === true ? '✓' : ok === false ? '✗' : '…'}</span>${txt}</li>`;
    const r = m.rx.find(x => x.mac_recu !== undefined || x.count != null) || m.rx[0];
    const L = [];
    L.push(info.chiffrement
      ? ligne(true, `<b>Confidentialité</b> : contenu chiffré avec 128-NEA${info.nea} (AES-CTR). Un espion ne lit rien.`)
      : ligne(false, `<b>Confidentialité</b> : aucun chiffrement, le contenu est lisible par tous.`));
    if (!info.integrite) L.push(ligne(false, `<b>Intégrité</b> : aucun MAC-I, une modification ne serait pas détectée.`));
    else if (!r || !r.mac_recu) L.push(ligne(null, `<b>Intégrité</b> : MAC-I 128-NIA${info.nia} (AES-CMAC) joint, en attente de vérification.`));
    else if (r.mac_calc && r.mac_recu === r.mac_calc) L.push(ligne(true, `<b>Intégrité</b> : MAC-I (AES-CMAC) recalculé par le récepteur : identique, message non modifié.`));
    else L.push(ligne(false, `<b>Intégrité</b> : MAC-I recalculé différent, message modifié ou mauvaise clé.`));
    if (info.count != null) {
      if (!r || r.count == null) L.push(ligne(null, `<b>Anti-rejeu</b> : COUNT ${info.count} joint, en attente de contrôle.`));
      else if (r.count > r.dernier_count) L.push(ligne(true, `<b>Anti-rejeu</b> : COUNT ${r.count} supérieur au dernier accepté (${r.dernier_count < 0 ? 'aucun' : r.dernier_count}), message neuf.`));
      else L.push(ligne(false, `<b>Anti-rejeu</b> : COUNT ${r.count} déjà vu, c'est une copie.`));
    }
    return `<h4>Protections appliquées à ce message</h4><ul class="prot">${L.join('')}</ul>`;
  }

  function libSens(m) {
    if (m.sbi) return `${m.sbi.de} → ${m.sbi.vers}`;
    if (m.liaison !== 'Uu') return ({ 'gnb->amf': 'gNB → AMF', 'amf->gnb': 'AMF → gNB', 'gnb->upf': 'gNB → UPF', 'upf->gnb': 'UPF → gNB' }[m.sens] || m.sens);
    return m.injecte ? (m.tx && m.tx.ent === 'faux_gnb' ? 'faux gNB → UE' : 'atk → UE') : m.sens === 'UL' ? 'UE → gNB' : 'gNB → UE';
  }
  function panneauJournal() {
    if (!S.journal.length) return `<p class="vide-p">Le journal des messages apparaîtra ici.</p>`;
    let h = `<table class="t"><thead><tr><th>Sens</th><th>Message</th><th>Résultat</th></tr></thead><tbody>`;
    for (const l of S.journal) {
      if (l.type === 'sep') { h += `<tr class="j-sep"><td colspan="3">${esc(l.label)}</td></tr>`; continue; }
      if (l.type === 'note') { h += `<tr class="j-note ${l.niveau}"><td colspan="3">${esc(l.texte)}</td></tr>`; continue; }
      const m = S.msgs.get(l.mid); if (!m) continue;
      const rej = m.rx.some(r => r.verdict === 'rejet'), acc = m.rx.some(r => r.verdict === 'ok');
      const res = (m.wire && !m.wire.sorties.length) ? puce('supprimé', 'ko') : rej ? puce('rejeté', 'ko') : acc ? puce('accepté', 'ok') : m.sbi ? puce('échangé', 'ok') : puce('en vol', '');
      const info = m.tx && m.tx.info;
      h += `<tr class="j-ligne ${m.mid === S.courant ? 'sel' : ''}" data-mid="${esc(m.mid)}"><td class="sens">${libSens(m)}</td><td>${esc(m.nom)}<br><span class="sous">${m.sbi ? 'TLS 1.3' : info ? (info.chiffrement ? 'chiffré' : 'lisible') + (info.integrite ? ' · intégrité' : '') : (m.liaison !== 'Uu' ? (S.tls[m.liaison] ? 'TLS 1.3' : 'sans TLS') : 'forgé')}</span></td><td>${res}</td></tr>`;
    }
    return h + '</tbody></table>';
  }

  function panneauCles() {
    const C = S.cles;
    if (!ENTS.some(e => Object.keys(C[e]).length)) return `<p class="vide-p">Les clés apparaîtront au fil de l'attachement. Ici on n'affiche que des empreintes (8 caractères) : la clé elle-même n'est jamais journalisée.</p>`;
    const T = { ue: 'UE', gnb: 'gNB', amf: 'AMF', ausf: 'AUSF', udm: 'UDM' };
    let h = `<p class="sous">Le téléphone et le réseau calculent chacun de leur côté les mêmes clés à partir de K, sans les échanger. Des empreintes identiques le prouvent. Une entité qui n'a aucune raison de connaître une clé ne la reçoit jamais.</p><table class="t cles"><thead><tr><th>Clé</th>${ENTS.map(e => `<th>${T[e]}</th>`).join('')}</tr></thead><tbody>`;
    for (const [nom, role] of CLES) {
      const vals = ENTS.map(e => C[e][nom]);
      const vus = vals.filter(Boolean);
      const meme = vus.length > 1 && vus.every(x => x === vus[0]);
      h += `<tr><td><b>${esc(nom)}</b><br><span class="sous">${esc(role)}</span></td>${ENTS.map((e, i) => `<td class="fp">${vals[i] ? esc(vals[i]) : ((NON_CONNUES[e] || []).includes(nom) && Object.keys(C[e]).length ? '<span class="inconnue">jamais connue</span>' : '—')}</td>`).join('')}</tr>`;
      if (meme) h += `<tr><td colspan="${ENTS.length + 1}" style="padding:0 6px 6px">${puce('identiques chez ' + ENTS.filter((e, i) => vals[i]).map(e => T[e]).join(', '), 'ok')}</td></tr>`;
    }
    h += '</tbody></table>';
    if (Object.keys(C.gnb).length) h += `<p class="sous" style="margin-top:10px">Le gNB ne reçoit que K_gNB et ce qui en dérive. Il ne connaît ni K ni les clés NAS : il relaie le NAS sans pouvoir le lire ni le modifier. L'AUSF ne connaît pas K, seulement K_AUSF.</p>`;
    return h;
  }

  function octetsFichier(nom) {
    const parts = [];
    for (const mid of S.ordre) {
      const m = S.msgs.get(mid);
      if (m && !m.copie && m.liaison === 'Uu' && m.nom.startsWith('Données : ' + nom + ' [') && m.hexSortie) {
        const o = octets(m.hexSortie); parts.push(o.slice(2, o.length - (m.tx && m.tx.info && m.tx.info.integrite ? S.infos.config.maci_octets : 0)));
      }
    }
    return [].concat(...parts);
  }
  function dessinerOctets(c, o) {
    const w = Math.max(8, Math.ceil(Math.sqrt(o.length))), h = Math.max(1, Math.ceil(o.length / w));
    c.width = w; c.height = h; const g = c.getContext('2d'); const im = g.createImageData(w, h);
    for (let i = 0; i < w * h; i++) {
      const b = i < o.length ? o[i] : 232;
      im.data[i * 4] = b; im.data[i * 4 + 1] = i < o.length ? (b * 7 + 40) & 255 : 237; im.data[i * 4 + 2] = i < o.length ? (b * 13 + 90) & 255 : 241; im.data[i * 4 + 3] = 255;
    }
    g.putImageData(im, 0, 0);
  }
  function panneauFichiers() {
    const noms = Object.keys(S.fichiersEv);
    if (!noms.length) return `<p class="vide-p">Les fichiers envoyés par le téléphone apparaîtront ici : l'original, ce que voit un espion sur la radio, et ce qui arrive à l'UPF (le cœur).</p>`;
    return noms.map(nom => {
      const f = S.fichiersEv[nom], e = f.envoi, r = f.reception;
      const estTxt = nom.endsWith('.txt');
      const egal = e && r && e.sha256 === r.sha256;
      const ob = octetsFichier(nom);
      const lectOb = ascii(ob.slice(0, 120));
      let h = `<div class="fichier"><h3>${esc(nom)}</h3><div class="sous">${e ? e.taille + ' octets envoyés en ' + e.chunks + ' message(s) radio' : ''}</div>`;
      h += `<div class="puces">${r ? (egal ? puce('contenu identique (SHA-256)', 'ok') : puce(r.complet ? 'contenu différent de l\'original' : 'fichier incomplet', 'ko')) : puce('en cours…', '')}</div><div class="trio">`;
      h += `<div><h5>Envoyé par l'UE</h5>${estTxt ? `<div class="txt">${esc(e && e.texte)}</div>` : `<img alt="original" src="/api/donnees/${encodeURIComponent(nom)}">`}</div>`;
      h += `<div><h5>Vu sur la radio</h5>${ob.length ? (estTxt ? `<div class="txt hexa">${esc(hexe(ob.slice(0, 64)))}<br><br>${esc(lectOb)}</div>` : `<canvas data-octets="${hexe(ob)}"></canvas>`) : '<div class="txt">—</div>'}</div>`;
      h += `<div><h5>Reçu par l'UPF</h5>${r ? (estTxt ? `<div class="txt">${esc(r.texte ?? '(incomplet)')}</div>` : (r.complet ? `<img alt="reçu" src="/api/sortie/${encodeURIComponent(S.token)}/${encodeURIComponent(r.nn)}/${encodeURIComponent(nom)}?v=${r.v}">` : '<div class="txt">incomplet</div>')) : '<div class="txt">—</div>'}</div></div>`;
      if (e && r) h += `<p class="sous" style="margin-top:6px">SHA-256 envoyé : ${esc(e.sha256.slice(0, 16))}… · reçu : ${esc(r.sha256.slice(0, 16))}…</p>`;
      return h + '</div>';
    }).join('');
  }

  function panneauMesures() {
    const msgs = S.ordre.map(m => S.msgs.get(m)).filter(m => m && m.tx && m.liaison === 'Uu');
    if (!msgs.length && !S.mesures.length) return `<p class="vide-p">Les mesures de l'attachement s'affichent ici (temps de calcul, octets échangés, messages rejetés).</p>`;
    const rej = msgs.filter(m => m.rx.some(r => r.verdict === 'rejet')).length;
    const octetsTot = msgs.reduce((s, m) => s + m.tx.taille, 0);
    const utiles = msgs.reduce((s, m) => s + (m.tx.clair_len || 0), 0);
    let h = `<table class="t"><tbody><tr><td>Messages émis</td><td><b>${msgs.length}</b></td></tr><tr><td>Messages rejetés</td><td><b>${rej}</b></td></tr><tr><td>Octets sur la radio (Uu)</td><td><b>${octetsTot}</b></td></tr><tr><td>Dont contenu utile</td><td><b>${utiles}</b> (${octetsTot ? Math.round(100 * utiles / octetsTot) : 0} %)</td></tr></tbody></table>`;
    const dur = S.mesures.filter(x => typeof x.valeur === 'number');
    if (dur.length) {
      const max = Math.max(...dur.filter(x => x.unite === 'ms').map(x => x.valeur), 1);
      h += `<h4>Durées et compteurs</h4><table class="t"><tbody>${dur.map(x => `<tr><td>${esc(x.nom)}</td><td style="width:45%">${x.unite === 'ms' ? `<div class="barre" style="width:${Math.max(2, 100 * x.valeur / max)}%"></div>` : ''}</td><td style="white-space:nowrap">${x.valeur} ${esc(x.unite)}</td></tr>`).join('')}</tbody></table>`;
    }
    const pr = Object.values(S.procs).filter(p => p.cpu_s != null);
    if (pr.length) h += `<h4>Ressources par programme</h4><table class="t"><thead><tr><th>Programme</th><th>CPU</th><th>Mémoire</th></tr></thead><tbody>${pr.map(p => `<tr><td>${esc(p.ent)}</td><td>${p.cpu_s} s</td><td>${p.rss_mo} Mo</td></tr>`).join('')}</tbody></table>`;
    const t = msgs.filter(m => m.tx.info && m.tx.info.dur_mac_ms != null);
    if (t.length) {
      const maxT = Math.max(...t.map(m => m.tx.info.dur_mac_ms + m.tx.info.dur_enc_ms), 0.01);
      h += `<h4>Coût de la protection par message</h4><table class="t"><thead><tr><th>Message</th><th>Chiffrement + MAC-I</th><th>Surcoût</th></tr></thead><tbody>${t.slice(0, 40).map(m => {
        const i = m.tx.info, tot = i.dur_mac_ms + i.dur_enc_ms, sur = m.tx.taille - (m.tx.clair_len || 0);
        return `<tr><td>${esc(nomCourt(m.nom))}</td><td><div class="barre" style="width:${Math.max(2, 100 * tot / maxT)}%"></div><span class="sous">${tot.toFixed(2)} ms</span></td><td class="sous">${sur > 0 ? "+" + sur : sur < 0 ? "−" + Math.abs(sur) : "0"} o</td></tr>`;
      }).join('')}</tbody></table>`;
    }
    return h;
  }

  function panneauNoeud() {
    const n = NOEUDS[S.noeud]; if (!n) return panneauMessage();
    return `<h3>${esc(n[0])}</h3><p>${esc(n[1])}</p><p><button class="lien" id="retour-msg">Revenir au message</button></p>`;
  }

  // ---------- branchements ----------------------------------------------------------------------------
  function marquerVue(v) { document.querySelectorAll('.vues button').forEach(b => b.classList.toggle('actif', b.dataset.vue === v)); }
  function init() {
    Scene3D.init($('#c'), $('#hud'));
    Scene3D.surClic(n => { S.noeud = n; S.onglet = 'noeud'; document.querySelectorAll('.onglets button').forEach(b => b.classList.remove('actif')); rendre(); const r = $('#retour-msg'); if (r) r.onclick = () => basculer('message'); });
    document.querySelectorAll('.onglets button').forEach(b => b.onclick = () => basculer(b.dataset.onglet));
    document.querySelectorAll('.vues button').forEach(b => b.onclick = () => { Scene3D.vue(b.dataset.vue); marquerVue(b.dataset.vue); });
    $('#btn-lancer').onclick = lancer;
    $('#btn-pause').onclick = () => { S.gele = !S.gele; Scene3D.geler(S.gele); if (!S.gele && S.degel) { S.degel(); S.degel = null; } majBoutons(); };
    $('#btn-suivant').onclick = () => { S.liberer++; if (S.reprise) { S.reprise(); S.reprise = null; } };
    $('#btn-fin').onclick = () => { S.instant = true; S.pause = false; S.gele = false; Scene3D.geler(false); Scene3D.reglerVitesse(S.vitesse, true); if (S.degel) { S.degel(); S.degel = null; } if (S.reprise) { S.reprise(); S.reprise = null; } majBoutons(); };
    $('#vitesse').onchange = e => { S.vitesse = parseFloat(e.target.value); Scene3D.reglerVitesse(S.vitesse, S.instant); };
    $('#pas').onchange = e => { S.pas = e.target.checked; if (S.enCours) { S.pause = S.pas; if (!S.pause && S.reprise) { S.reprise(); S.reprise = null; } majBoutons(); } };
    $('#suivre').onchange = e => { S.suivre = e.target.checked; };
    $('#btn-aide').onclick = () => $('#guide').showModal();
    dessinerEtapes(); rendre();
    charger();
    window.__S = S;   // utile pour les tests de la page
  }
  window.addEventListener('DOMContentLoaded', init);
})();
