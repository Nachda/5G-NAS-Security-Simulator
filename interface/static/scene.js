/* ============================================================================
   scene.js - Scène 3D (Three.js) : UE, canal radio, gNB, cœur embarqué, attaquant.
   Aucune cryptographie ici : on ne fait qu'animer ce que le journal raconte.
   ============================================================================ */
const Scene3D = (() => {
  const COL = { chiffre: 0x0f8b8d, integrite: 0xe09f1f, clair: 0xd62839, ue: 0x3a5ba0, encre: 0x14213d,
                nas: 0x7b5ea7, rrc: 0x2f6fb0, drb: 0x5a6b7a, ngap: 0x2a8f6a, sbi: 0xb5651d, gris: 0x8a97a3, ok: 0x2e9e6b };
  const ANCRES = { ue: [-8.5, 1.9, 0], canal: [-4.2, 2.5, 0], gnb: [0, 3.0, 0], tap: [3.4, 1.4, 0], amf: [7, 1.6, 0],
                   upf: [7, 1.6, 3.8], ausf: [10.6, 1.6, -1.4], udm: [14, 1.6, -1.4], atk: [-4.2, 4.6, 0] };
  const liens = {};
  let renderer, scene, camera, canvas, hud;
  let vitesse = 1, instant = false;
  // horloge virtuelle : elle s'arrête quand l'animation est gelée (bouton Pause)
  let gele = false, horloge = 0, dernierReel = performance.now();
  const hz = () => horloge;
  const noeuds = {}, tweens = [], paquets = new Set(), anneaux = [];
  const cam = { cible: new THREE.Vector3(0, 1.8, 0), r: 18, th: 0, ph: 0.3 };
  let camVers = null;

  const V = (a) => new THREE.Vector3(a[0], a[1], a[2]);
  const mat = (c, o = {}) => new THREE.MeshStandardMaterial(Object.assign({ color: c, roughness: 0.55, metalness: 0.1 }, o));

  function init(canvasEl, hudEl) {
    canvas = canvasEl; hud = hudEl;
    renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    scene = new THREE.Scene();
    scene.background = new THREE.Color(0xe8edf1);
    scene.fog = new THREE.Fog(0xe8edf1, 30, 60);
    camera = new THREE.PerspectiveCamera(42, 1, 0.1, 100);
    scene.add(new THREE.HemisphereLight(0xffffff, 0xb7c4cf, 0.95));
    const sun = new THREE.DirectionalLight(0xffffff, 0.8); sun.position.set(-6, 12, 9); scene.add(sun);
    construire();
    redim();
    new ResizeObserver(redim).observe(canvas.parentElement);
    souris();
    requestAnimationFrame(boucle);
  }

  function aretes(mesh, couleur = 0x14213d, op = 0.55) {
    const l = new THREE.LineSegments(new THREE.EdgesGeometry(mesh.geometry),
      new THREE.LineBasicMaterial({ color: couleur, transparent: true, opacity: op }));
    mesh.add(l); return l;
  }

  function etiquette(nom, texte, sousTexte) {
    const el = document.createElement('div');
    el.className = 'tag3d'; el.dataset.noeud = nom;
    el.innerHTML = `<b>${texte}</b>${sousTexte ? `<span>${sousTexte}</span>` : ''}`;
    hud.appendChild(el);
    return el;
  }

  function construire() {
    // sol
    const sol = new THREE.Mesh(new THREE.CircleGeometry(30, 64), mat(0xdfe6ec, { roughness: 1 }));
    sol.rotation.x = -Math.PI / 2; sol.position.y = -0.02; scene.add(sol);
    const grille = new THREE.GridHelper(40, 40, 0xc3cfd8, 0xd0dae1); grille.position.y = 0; scene.add(grille);

    // UE : téléphone
    const ue = new THREE.Group(); ue.position.set(ANCRES.ue[0], 0, 0); ue.rotation.y = 0.35;
    const corps = new THREE.Mesh(new THREE.BoxGeometry(1.0, 1.9, 0.14), mat(0x1c2b4a)); corps.position.y = 1.05; ue.add(corps);
    const ecran = new THREE.Mesh(new THREE.PlaneGeometry(0.84, 1.62), new THREE.MeshStandardMaterial({ color: 0xcfe8ff, emissive: 0x6aa6d8, emissiveIntensity: 0.55 }));
    ecran.position.set(0, 1.08, 0.075); ue.add(ecran);
    const socle = new THREE.Mesh(new THREE.CylinderGeometry(0.7, 0.8, 0.1, 32), mat(0x9fb0bf)); socle.position.y = 0.05; ue.add(socle);
    [corps, ecran, socle].forEach(m => m.userData.noeud = 'ue');
    scene.add(ue);
    noeuds.ue = { groupe: ue, pick: [corps, ecran, socle], teintes: [corps.material] };

    // gNB : pylône + armoire + antennes secteur
    const gnb = new THREE.Group(); gnb.position.set(ANCRES.gnb[0], 0, 0);
    const armoire = new THREE.Mesh(new THREE.BoxGeometry(1.8, 1.0, 1.3), mat(0xc9d3dc)); armoire.position.y = 0.5; gnb.add(armoire); aretes(armoire);
    const mat_ = new THREE.Mesh(new THREE.CylinderGeometry(0.1, 0.17, 5.0, 16), mat(0x6b7c8c)); mat_.position.y = 3.0; gnb.add(mat_);
    const antennes = [];
    for (let i = 0; i < 3; i++) {
      const a = new THREE.Mesh(new THREE.BoxGeometry(0.34, 1.25, 0.14), mat(0xeef2f5));
      const ang = i * 2 * Math.PI / 3 + Math.PI / 2;
      a.position.set(Math.cos(ang) * 0.42, 5.0, Math.sin(ang) * 0.42); a.rotation.y = -ang + Math.PI / 2; gnb.add(a); aretes(a); antennes.push(a);
    }
    const feu = new THREE.Mesh(new THREE.SphereGeometry(0.13, 16, 16), new THREE.MeshStandardMaterial({ color: 0x0f8b8d, emissive: 0x0f8b8d, emissiveIntensity: 0.9 }));
    feu.position.y = 5.75; gnb.add(feu);
    [armoire, mat_, ...antennes].forEach(m => m.userData.noeud = 'gnb');
    scene.add(gnb);
    noeuds.gnb = { groupe: gnb, pick: [armoire, mat_, ...antennes], teintes: [armoire.material] };

    // fonctions du coeur : blocs (AMF, AUSF, UDM, UPF) et espion de lien (tap)
    function bloc(nom, couleur, larg, haut, prof, bord) {
      const g = new THREE.Group(); g.position.set(ANCRES[nom][0], 0, ANCRES[nom][2]);
      const m = new THREE.Mesh(new THREE.BoxGeometry(larg, haut, prof), mat(couleur, { transparent: true, opacity: 0.93 }));
      m.position.y = haut / 2 + 0.1; g.add(m); aretes(m, bord, 0.9); m.userData.noeud = nom;
      scene.add(g); noeuds[nom] = { groupe: g, pick: [m], teintes: [m.material] };
    }
    bloc('amf', 0xcfc3e6, 1.7, 1.5, 1.5, 0x7b5ea7);
    bloc('ausf', 0xd8d0ec, 1.4, 1.1, 1.3, 0x7b5ea7);
    bloc('udm', 0xe2dbf1, 1.4, 1.1, 1.3, 0x7b5ea7);
    bloc('upf', 0xc9e3d7, 1.5, 1.1, 1.4, 0x2a8f6a);
    const tap = new THREE.Group(); tap.position.set(ANCRES.tap[0], 0, 0);
    const bal = new THREE.Mesh(new THREE.CylinderGeometry(0.2, 0.34, 1.5, 6), mat(0xe9b9bf, { transparent: true, opacity: 0.9 })); bal.position.y = 0.85; tap.add(bal); aretes(bal, 0xd62839, 0.8);
    bal.userData.noeud = 'tap'; scene.add(tap); noeuds.tap = { groupe: tap, pick: [bal], teintes: [bal.material] };

    // canal radio : portique
    const canal = new THREE.Group(); canal.position.set(ANCRES.canal[0], 0, 0);
    const tore = new THREE.Mesh(new THREE.TorusGeometry(1.6, 0.06, 12, 64), mat(0x7f95a8)); tore.rotation.y = Math.PI / 2; tore.position.y = 2.5; canal.add(tore);
    const disque = new THREE.Mesh(new THREE.CircleGeometry(1.55, 48), new THREE.MeshBasicMaterial({ color: 0xaec3d4, transparent: true, opacity: 0.22, side: THREE.DoubleSide }));
    disque.rotation.y = Math.PI / 2; disque.position.y = 2.5; canal.add(disque);
    [-1.6, 1.6].forEach(z => { const p = new THREE.Mesh(new THREE.CylinderGeometry(0.06, 0.06, 2.5, 8), mat(0x7f95a8)); p.position.set(0, 1.25, z); canal.add(p); });
    tore.userData.noeud = 'canal';
    scene.add(canal);
    noeuds.canal = { groupe: canal, pick: [tore, disque], teintes: [tore.material], disque };

    // liens : Uu (pointillés), N2 / N3 / N12 / N13 (traits pleins) + étiquette de protocole
    function lien(id, pts, couleur, pointille, texte, ancre) {
      const courbe = new THREE.CatmullRomCurve3(pts.map(V));
      const g = new THREE.BufferGeometry().setFromPoints(courbe.getPoints(60));
      const l = new THREE.Line(g, pointille ? new THREE.LineDashedMaterial({ color: couleur, dashSize: 0.28, gapSize: 0.2 })
                                           : new THREE.LineBasicMaterial({ color: couleur }));
      if (pointille) l.computeLineDistances();
      scene.add(l);
      const el = document.createElement('div'); el.className = 'tag-lien'; el.textContent = texte; hud.appendChild(el);
      liens[id] = { ligne: l, el, ancre: V(ancre), defaut: texte };
    }
    lien('uu', [ANCRES.ue, [-6.2, 2.7, 0], ANCRES.canal, [-2.0, 2.9, 0], ANCRES.gnb], 0x7f95a8, true, 'Uu · RRC + PDCP (NIA2 / NEA2)', [-6.3, 4.4, 0]);
    lien('n2', [[0.6, 0.5, 0], ANCRES.tap, [5.6, 0.9, 0], [6.2, 1.2, 0]], 0x7b5ea7, false, 'N2 · NGAP + TLS 1.3', [3.4, 0.1, 1.3]);
    lien('n3', [[0.4, 0.5, 0.4], [3.4, 0.6, 2.2], [6.2, 1.0, 3.6]], 0x2a8f6a, false, 'N3 · GTP-U + TLS 1.3', [3.2, 0.3, 3.2]);
    lien('n12', [[7.8, 1.6, -0.3], [9.8, 1.6, -1.2]], 0xb5651d, false, 'N12 · HTTP + TLS 1.3', [8.8, 0.15, 0.6]);
    lien('n13', [[11.3, 1.6, -1.4], [13.3, 1.6, -1.4]], 0xb5651d, false, 'N13 · HTTP + TLS 1.3', [12.2, 0.15, -0.4]);

    // attaquant
    const atk = new THREE.Group(); atk.position.set(...ANCRES.atk);
    const oct = new THREE.Mesh(new THREE.OctahedronGeometry(0.55), mat(0xd62839, { emissive: 0x7a1020, emissiveIntensity: 0.6 })); atk.add(oct); aretes(oct, 0x5a0b16, 0.8);
    const oeil = new THREE.Mesh(new THREE.SphereGeometry(0.16, 16, 16), new THREE.MeshBasicMaterial({ color: 0xffffff })); oeil.position.set(0, 0.02, 0.45); atk.add(oeil);
    atk.visible = false; atk.userData.noeud = 'atk'; oct.userData.noeud = 'atk';
    scene.add(atk);
    noeuds.atk = { groupe: atk, pick: [oct], teintes: [oct.material], oct };

    // ondes autour des antennes (UE et gNB)
    [[ANCRES.ue[0], 2.2], [ANCRES.gnb[0], 5.0]].forEach(([x, y]) => {
      for (let i = 0; i < 3; i++) {
        const r = new THREE.Mesh(new THREE.RingGeometry(0.9, 0.95, 48), new THREE.MeshBasicMaterial({ color: 0x0f8b8d, transparent: true, opacity: 0.0, side: THREE.DoubleSide }));
        r.rotation.y = Math.PI / 2; r.position.set(x + (x < -2 ? 0.5 : -0.5), y, 0); r.userData.phase = i / 3; r.userData.x0 = r.position.x; r.userData.dir = x < -2 ? 1 : -1;
        scene.add(r); anneaux.push(r);
      }
    });

    // étiquettes permanentes
    noeuds.ue.tag = etiquette('ue', 'UE', 'téléphone · USIM');
    noeuds.gnb.tag = etiquette('gnb', 'gNodeB', 'station de base');
    noeuds.canal.tag = etiquette('canal', 'Radio Uu', 'canal simulé · milieu hostile');
    noeuds.tap.tag = etiquette('tap', 'Lien N2 / N3', 'point d\'écoute possible');
    noeuds.amf.tag = etiquette('amf', 'AMF', 'NAS · NGAP');
    noeuds.ausf.tag = etiquette('ausf', 'AUSF', 'authentification');
    noeuds.udm.tag = etiquette('udm', 'UDM', 'abonnés · SIDF');
    noeuds.upf.tag = etiquette('upf', 'UPF', 'plan usager');
    noeuds.atk.tag = etiquette('atk', 'Attaquant', 'voit tous les octets'); noeuds.atk.tag.style.display = 'none';
    Object.keys(ANCRES).forEach(k => { noeuds[k].ancre = V(ANCRES[k]); });
    noeuds.ue.ancre = new THREE.Vector3(ANCRES.ue[0], 3.1, 0); noeuds.gnb.ancre = new THREE.Vector3(ANCRES.gnb[0], 6.5, 0);
    noeuds.canal.ancre = new THREE.Vector3(ANCRES.canal[0], 0.1, 1.9); noeuds.tap.ancre = new THREE.Vector3(ANCRES.tap[0], 2.2, 0);
    noeuds.amf.ancre = new THREE.Vector3(ANCRES.amf[0], 2.4, 0); noeuds.upf.ancre = new THREE.Vector3(ANCRES.upf[0], 2.0, ANCRES.upf[2]);
    noeuds.ausf.ancre = new THREE.Vector3(ANCRES.ausf[0], 2.0, ANCRES.ausf[2]); noeuds.udm.ancre = new THREE.Vector3(ANCRES.udm[0], 2.0, ANCRES.udm[2]);
    noeuds.atk.ancre = new THREE.Vector3(ANCRES.atk[0], 5.4, 0);
  }

  // --- caméra orbitale maison -------------------------------------------------------------
  function majCamera() {
    const { cible, r, th, ph } = cam;
    camera.position.set(cible.x + r * Math.sin(th) * Math.cos(ph), cible.y + r * Math.sin(ph), cible.z + r * Math.cos(th) * Math.cos(ph));
    camera.lookAt(cible);
  }
  function souris() {
    let drag = null;
    canvas.addEventListener('pointerdown', e => { drag = { x: e.clientX, y: e.clientY, bouge: false }; canvas.setPointerCapture(e.pointerId); camVers = null; });
    canvas.addEventListener('pointermove', e => {
      if (!drag) return;
      const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
      if (Math.abs(dx) + Math.abs(dy) > 3) drag.bouge = true;
      cam.th -= dx * 0.006; cam.ph = Math.max(0.05, Math.min(1.3, cam.ph + dy * 0.005));
      drag.x = e.clientX; drag.y = e.clientY;
    });
    canvas.addEventListener('pointerup', e => {
      if (drag && !drag.bouge) cliquer(e);
      drag = null;
    });
    canvas.addEventListener('wheel', e => { e.preventDefault(); cam.r = Math.max(5, Math.min(30, cam.r * (1 + Math.sign(e.deltaY) * 0.08))); camVers = null; }, { passive: false });
  }
  const rayon = new THREE.Raycaster(); let surClic = () => {};
  function cliquer(e) {
    const b = canvas.getBoundingClientRect();
    rayon.setFromCamera(new THREE.Vector2(((e.clientX - b.left) / b.width) * 2 - 1, -((e.clientY - b.top) / b.height) * 2 + 1), camera);
    const cibles = Object.values(noeuds).flatMap(n => n.groupe.visible ? n.pick : []);
    const h = rayon.intersectObjects(cibles, false)[0];
    if (h) surClic(h.object.userData.noeud);
  }
  const VUES = {
    ensemble: { cible: [2.8, 2.2, 0.2], r: 21, th: 0, ph: 0.24 },
    ue: { cible: [-8.5, 1.8, 0], r: 8.5, th: 0.55, ph: 0.2 },
    espion: { cible: [-4.2, 2.6, 0], r: 14, th: 0.0, ph: 0.34 },
    gnb: { cible: [0.5, 2.8, 0], r: 11, th: -0.35, ph: 0.22 },
    coeur: { cible: [9.2, 1.4, 0], r: 16, th: -0.3, ph: 0.3 },
  };
  let vueCourante = 'ensemble';
  function vue(nom) { vueCourante = nom; const v = VUES[nom]; camVers = { cible: V(v.cible), r: v.r, th: v.th, ph: v.ph }; }

  function redim() {
    const p = canvas.parentElement;
    const w = p.clientWidth, h = p.clientHeight;
    if (!w || !h) return;
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    cam.r = cam.r; // inchangé
    camera.fov = 42; camera.updateProjectionMatrix();
    // distance pour que 18 unités de large tiennent dans le cadre
    VUES.ensemble.r = Math.max(18, Math.min(48, 15.5 / (camera.aspect * Math.tan(21 * Math.PI / 180))));
    if (!cam.initialise) { cam.initialise = true; vue('ensemble'); Object.assign(cam, { r: VUES.ensemble.r }); }
    else if (vueCourante === 'ensemble') vue('ensemble');
  }

  // --- animation ---------------------------------------------------------------------------------
  function tween(ms, fn) {
    return new Promise(res => {
      const d = instant ? 1 : Math.max(1, ms / vitesse);
      tweens.push({ t0: hz(), d, fn, res });
    });
  }
  const facile = t => t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2;
  const attente = ms => tween(ms, () => {});

  function positionCourbe(a, b, t) {
    const p = a.clone().lerp(b, t);
    p.y += Math.sin(Math.PI * t) * 0.35;
    return p;
  }

  function creerPaquet(spec) {
    // spec : { depart, couche, integrite, chiffrement, altere, label, petit }
    const g = new THREE.Group();
    const s = spec.petit ? 0.6 : 1;
    const couleurCouche = { NAS: COL.nas, RRC: COL.rrc, DRB: COL.drb, NGAP: COL.ngap, SBI: COL.sbi }[spec.couche] || COL.gris;
    const noyau = new THREE.Mesh(new THREE.BoxGeometry(0.34 * s, 0.34 * s, 0.34 * s), mat(couleurCouche, { emissive: couleurCouche, emissiveIntensity: 0.25 }));
    g.add(noyau);
    const chiffre = spec.chiffrement, integre = spec.integrite;
    const couleurCoque = chiffre ? COL.chiffre : (integre ? COL.integrite : COL.clair);
    const coque = new THREE.Mesh(new THREE.BoxGeometry(0.56 * s, 0.56 * s, 0.56 * s),
      new THREE.MeshStandardMaterial({ color: couleurCoque, transparent: true, opacity: chiffre ? 0.93 : (integre ? 0.28 : 0.12), roughness: 0.4 }));
    g.add(coque);
    const are = aretes(coque, couleurCoque, chiffre ? 0.9 : 1);
    if (integre && !spec.petit) {
      const sceau = new THREE.Mesh(new THREE.SphereGeometry(0.1, 12, 12), new THREE.MeshStandardMaterial({ color: COL.integrite, emissive: COL.integrite, emissiveIntensity: 0.7 }));
      sceau.position.set(0.3, 0.3, 0.3); g.add(sceau);
    }
    g.position.copy(V(ANCRES[spec.depart] || ANCRES.ue));
    scene.add(g);
    const el = document.createElement('div');
    el.className = 'tagpkt'; el.textContent = spec.label || ''; hud.appendChild(el);
    const p = { g, el, pos: ANCRES[spec.depart] ? V(ANCRES[spec.depart]) : V(ANCRES.ue), coque, are, noyau, spec };
    paquets.add(p);
    return p;
  }
  function aller(p, vers, ms) {
    const a = p.pos.clone(), b = V(ANCRES[vers]);
    return tween(ms, t => { const q = positionCourbe(a, b, facile(t)); p.g.position.copy(q); p.g.rotation.y += 0.05; p.g.rotation.x += 0.02; if (t >= 1) p.pos = b; });
  }
  function retirer(p) {
    paquets.delete(p); scene.remove(p.g); p.el.remove();
  }
  function dissoudre(p, couleur) {
    return tween(450, t => {
      p.g.scale.setScalar(1 + t * 0.9);
      p.coque.material.opacity = (1 - t) * 0.8;
      if (couleur !== undefined) p.coque.material.color.setHex(couleur);
    }).then(() => retirer(p));
  }
  function teinter(p, couleur) {
    p.coque.material.color.setHex(couleur); p.are.material.color.setHex(couleur);
    p.noyau.material.emissive.setHex(couleur);
  }

  function anneau(nom, couleur, taille = 1) {
    const n = noeuds[nom]; if (!n) return Promise.resolve();
    const pos = V(ANCRES[nom]).clone();
    const r = new THREE.Mesh(new THREE.RingGeometry(0.5, 0.62, 48), new THREE.MeshBasicMaterial({ color: couleur, transparent: true, opacity: 0.9, side: THREE.DoubleSide }));
    r.position.copy(pos); r.rotation.x = -Math.PI / 2 + 0.35; r.rotation.z = 0; scene.add(r);
    return tween(650, t => { r.scale.setScalar(1 + t * 3 * taille); r.material.opacity = 0.9 * (1 - t); }).then(() => scene.remove(r));
  }
  function secouer(nom) {
    const n = noeuds[nom]; if (!n) return Promise.resolve();
    const g = n.groupe, x0 = g.position.x;
    return tween(420, t => { g.position.x = x0 + Math.sin(t * 28) * 0.1 * (1 - t); }).then(() => { g.position.x = x0; });
  }
  function teinte(nom, couleur, ms = 900) {
    const n = noeuds[nom]; if (!n) return;
    n.teintes.forEach(m => { if (!m.emissive) return; m.emissive.setHex(couleur); m.emissiveIntensity = 0.7; });
    setTimeout(() => n.teintes.forEach(m => { if (m.emissive) { m.emissive.setHex(nom === 'atk' ? 0x7a1020 : 0x000000); m.emissiveIntensity = nom === 'atk' ? 0.6 : 0; } }), ms / (instant ? 20 : vitesse));
  }
  function bulle(nom, texte, couleur = '#14213d', ms = 1800) {
    const el = document.createElement('div');
    el.className = 'bulle3d'; el.style.borderColor = couleur; el.style.color = couleur; el.textContent = texte;
    el.dataset.noeud = nom; hud.appendChild(el);
    bulles.add(el);
    setTimeout(() => { el.remove(); bulles.delete(el); }, ms / (instant ? 20 : Math.max(0.6, vitesse)));
    return el;
  }
  const bulles = new Set();

  function attaquant(visible, role = 'Attaquant', ou = 'canal') {
    const x = ANCRES[ou][0];
    ANCRES.atk[0] = x; noeuds.atk.groupe.position.x = x; noeuds.atk.ancre.x = x; noeuds.atk.groupe.position.z = 0;
    noeuds.atk.groupe.visible = visible;
    noeuds.atk.tag.style.display = visible ? '' : 'none';
    noeuds.atk.tag.querySelector('b').textContent = role;
  }
  function etatNoeud(nom, couleur) {   // ex. gNB malveillant, UE usurpée : liseré rouge permanent
    const n = noeuds[nom];
    n.tag.classList.toggle('mal', !!couleur);
  }
  function majLien(id, texte, etat) {          // etat : '', 'ok', 'ko'
    const l = liens[id]; if (!l) return;
    if (texte) l.el.textContent = texte;
    l.el.classList.toggle('ok', etat === 'ok'); l.el.classList.toggle('ko', etat === 'ko');
    const c = etat === 'ko' ? COL.clair : etat === 'ok' ? COL.ok : null;
    if (c !== null) l.ligne.material.color.setHex(c);
  }
  function reinitialiserLiens() {
    const base = { uu: 0x7f95a8, n2: 0x7b5ea7, n3: 0x2a8f6a, n12: 0xb5651d, n13: 0xb5651d };
    Object.entries(liens).forEach(([id, l]) => { l.el.textContent = l.defaut; l.el.classList.remove('ok', 'ko'); l.ligne.material.color.setHex(base[id]); });
  }
  function nettoyer() {
    [...paquets].forEach(retirer);
    bulles.forEach(b => b.remove()); bulles.clear();
    ['ue', 'gnb', 'amf', 'canal', 'atk', 'tap'].forEach(k => noeuds[k] && noeuds[k].tag && noeuds[k].tag.classList.remove('mal'));
  }

  function boucle(t) {
    const reel = performance.now();
    if (!gele) horloge += reel - dernierReel;
    dernierReel = reel;
    const maintenant = hz();
    for (let i = tweens.length - 1; i >= 0; i--) {
      const tw = tweens[i];
      const p = Math.min(1, (maintenant - tw.t0) / tw.d);
      tw.fn(p);
      if (p >= 1) { tweens.splice(i, 1); tw.res(); }
    }
    // ondes
    anneaux.forEach(r => {
      const ph = ((t / 2200) + r.userData.phase) % 1;
      r.scale.setScalar(0.4 + ph * 2.6); r.position.x = r.userData.x0 + r.userData.dir * ph * 1.4;
      r.material.opacity = (1 - ph) * 0.35;
    });
    noeuds.atk.oct.rotation.y += 0.01; noeuds.atk.groupe.position.y = ANCRES.atk[1] + Math.sin(t / 600) * 0.12;
    if (camVers) {
      cam.cible.lerp(camVers.cible, 0.06); cam.r += (camVers.r - cam.r) * 0.06;
      cam.th += (camVers.th - cam.th) * 0.06; cam.ph += (camVers.ph - cam.ph) * 0.06;
      if (Math.abs(camVers.r - cam.r) < 0.02 && Math.abs(camVers.th - cam.th) < 0.005) camVers = null;
    }
    majCamera();
    renderer.render(scene, camera);
    placerEtiquettes();
    requestAnimationFrame(boucle);
  }

  const tmp = new THREE.Vector3();
  function projeter(v) {
    tmp.copy(v).project(camera);
    return { x: (tmp.x * 0.5 + 0.5) * canvas.clientWidth, y: (-tmp.y * 0.5 + 0.5) * canvas.clientHeight, derriere: tmp.z > 1 };
  }
  function placerEtiquettes() {
    Object.entries(noeuds).forEach(([k, n]) => {
      if (!n.tag) return;
      const q = projeter(n.ancre);
      n.tag.style.transform = `translate(-50%,-50%) translate(${q.x}px,${q.y}px)`;
    });
    Object.values(liens).forEach(l => {
      const q = projeter(l.ancre);
      l.el.style.transform = `translate(-50%,-50%) translate(${q.x}px,${q.y}px)`;
    });
    paquets.forEach(p => {
      const q = projeter(p.g.position.clone().add(new THREE.Vector3(0, 0.55, 0)));
      p.el.style.transform = `translate(-50%,-100%) translate(${q.x}px,${q.y}px)`;
    });
    bulles.forEach(b => {
      const n = noeuds[b.dataset.noeud];
      const a = n ? n.ancre.clone().add(new THREE.Vector3(0, b.dataset.noeud === 'atk' ? 0.9 : 0.9, 0)) : new THREE.Vector3();
      const q = projeter(a);
      b.style.transform = `translate(-50%,-100%) translate(${q.x}px,${q.y}px)`;
    });
  }

  return {
    init, vue, creerPaquet, aller, retirer, dissoudre, teinter, anneau, secouer, teinte, bulle, attaquant,
    etatNoeud, nettoyer, attente, tween, COL, lien: majLien, reinitialiserLiens,
    surClic: f => { surClic = f; },
    reglerVitesse: (v, inst) => { vitesse = v; instant = !!inst; },
    geler: g => { gele = !!g; },
  };
})();
