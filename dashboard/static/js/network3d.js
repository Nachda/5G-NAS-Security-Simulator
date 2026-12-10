(() => {
  const $ = (id) => document.getElementById(id);
  const runButton = $('run-btn');
  const scenarioButtons = [...document.querySelectorAll('.scenario-btn')];
  let selectedScenario = 'network';
  let activeRun = null;
  let seenEvents = 0;
  let pollHandle = null;
  let eventSource = null;
  let playbackPaused = false;
  let eventQueue = [];
  let playbackTimer = null;
  let runCompleted = false;
  let streamEnded = false;
  let completedResult = null;

  scenarioButtons.forEach((button) => {
    button.addEventListener('click', () => {
      if (activeRun) return;
      selectedScenario = button.dataset.scenario;
      scenarioButtons.forEach((item) => item.classList.toggle('active', item === button));
    });
  });

  function addConsole(side, message, kind = 'normal') {
    const target = $(side === 'ue' ? 'ue-console' : 'gnb-console');
    if (!target) return;
    if (target.querySelector('.console-placeholder')) target.innerHTML = '';
    const line = document.createElement('p');
    line.className = 'console-line';
    line.textContent = message;
    if (kind === 'error') line.style.color = '#c94b60';
    if (kind === 'success') line.style.color = '#13875f';
    target.appendChild(line);
    target.scrollTop = target.scrollHeight;
  }

  function formatTime(value) {
    if (!value) return '';
    const date = new Date(value);
    return date.toLocaleTimeString('fr-FR', {
      hour: '2-digit', minute: '2-digit', second: '2-digit'
    });
  }

  function eventDirection(event) {
    if (event.direction) return event.direction;
    if (event.destination == null) return `Traitement local · ${event.source || 'équipement'}`;
    return `${event.source || '—'} → ${event.destination || '—'}`;
  }

  function updateInspector(event) {
    const metadata = event.metadata || {};
    const localEvent = ['application_message', 'decryption_success', 'security_rejection', 'security_decision'].includes(event.event_type);
    const values = {
      'inspect-protocol': event.protocol || '—',
      'inspect-direction': eventDirection(event),
      'inspect-type': event.event_type || '—',
      'inspect-size': event.size_bytes != null ? `${event.size_bytes} octets` : (localEvent ? 'Non applicable · traitement local' : '—'),
      'inspect-latency': event.latency_ms != null ? `${event.latency_ms} ms` : (event.event_type === 'packet_sent' ? 'En attente de réception' : 'Non mesurée · hors transport'),
      'inspect-operation': metadata.operation || metadata.action || (localEvent ? 'Traitement local' : '—')
    };
    Object.entries(values).forEach(([id, value]) => { if ($(id)) $(id).textContent = value; });
    if ($('inspector-kind')) $('inspector-kind').textContent = event.event_type || 'ÉVÉNEMENT';
  }

  function consumeNextEvent() {
    if (playbackPaused || !eventQueue.length) {
      if (runCompleted && streamEnded && !eventQueue.length) finishUi(!!(completedResult && completedResult.success));
      return;
    }
    const event = eventQueue.shift();
    seenEvents++;
    displayEvent(event);
    if (eventQueue.length) playbackTimer = setTimeout(consumeNextEvent, 180);
    else if (runCompleted && streamEnded) finishUi(!!(completedResult && completedResult.success));
  }

  function enqueueEvent(event) {
    eventQueue.push(event);
    if (!playbackPaused && !playbackTimer) consumeNextEvent();
  }

  function closeEventStream() {
    if (eventSource) { eventSource.close(); eventSource = null; }
  }

  function displayEvent(event) {
    const feed = $('event-feed');
    if (!feed) return;
    updateInspector(event);
    const empty = feed.querySelector('.empty-state');
    if (empty) empty.remove();

    const item = document.createElement('div');
    const type = event.event_type || 'event';
    item.className = 'event-item ' + (
      type.includes('attack') || type.includes('modified') || type.includes('dropped') || type.includes('rejection')
        ? 'attack'
        : (type.includes('authentication') || type.includes('key_derivation') ? 'security' : '')
    );

    const details = typeof event.details === 'object' && event.details
      ? event.details.details
      : event.details;
    const title = typeof event.details === 'object' && event.details
      ? event.details.title
      : type.replaceAll('_', ' ');

    const heading = document.createElement('b');
    heading.textContent = title || type;
    const description = document.createElement('p');
    description.textContent = details || event.protocol || 'Événement enregistré.';
    const meta = document.createElement('div');
    meta.className = 'event-meta';
    const protocol = document.createElement('span');
    protocol.textContent = event.protocol || 'SIMULATION';
    const direction = document.createElement('span');
    direction.textContent = eventDirection(event);
    const time = document.createElement('span');
    time.textContent = formatTime(event.timestamp);
    meta.append(protocol, direction, time);
    item.append(heading, description, meta);
    feed.appendChild(item);
    feed.scrollTop = feed.scrollHeight;

    if ($('event-count')) $('event-count').textContent = String(seenEvents);
    if ($('link-caption')) {
      $('link-caption').textContent = `${eventDirection(event)} · ${event.protocol || type}`;
    }

    if (event.source === 'UE') {
      addConsole('ue', `${title || type} : ${details || event.protocol || ''}`, type.includes('modified') ? 'error' : 'normal');
    }
    if (event.source === 'gNodeB' || event.destination === 'gNodeB') {
      addConsole('gnb', `${title || type} — ${details || event.protocol || ''}`, type.includes('attack') || type.includes('modified') ? 'error' : 'normal');
    }
    if (event.event_type === 'packet_sent') {
      const isAttack = event.event_type?.includes('modified') || event.event_type?.includes('attack') || event.event_type?.includes('dropped');
      scene.sendPacket(
        event.source,
        event.destination,
        isAttack ? '#d62839' : (event.metadata?.operation === 'secure_data' ? '#159fca' : '#e09f1f'),
        event.metadata || {}
      );
    }
  }

  function updateMetrics(metrics = {}) {
    const set = (id, value) => {
      const element = $(id);
      if (element) element.textContent = value ?? '—';
    };
    set('m-duration', metrics.duration_ms != null ? `${metrics.duration_ms}` : '—');
    set('m-latency', metrics.average_latency_ms != null ? `${metrics.average_latency_ms}` : '—');
    set('m-throughput', metrics.throughput_kbps != null ? `${metrics.throughput_kbps}` : '—');
    set('m-bytes', metrics.bytes_transmitted != null ? `${metrics.bytes_transmitted}` : '—');
    set('m-packets', metrics.packets_sent != null ? `${metrics.packets_sent} / ${metrics.packets_received}` : '—');
    set('m-cpu', metrics.cpu_time_ms != null ? `${metrics.cpu_time_ms}` : '—');
    set('m-accepted', metrics.accepted_messages ?? '—');
    set('m-rejected', metrics.rejected_messages ?? '—');
    set('m-loss', metrics.packet_loss_rate != null ? `${(metrics.packet_loss_rate * 100).toFixed(2)}%` : '—');
    set('m-security-reject-rate', metrics.security_rejection_rate != null ? `${(metrics.security_rejection_rate * 100).toFixed(2)}%` : '—');
  }

  function resetView() {
    seenEvents = 0;
    eventQueue = [];
    playbackPaused = false;
    runCompleted = false;
    streamEnded = false;
    completedResult = null;
    if (playbackTimer) { clearTimeout(playbackTimer); playbackTimer = null; }
    closeEventStream();
    if ($('playback-toggle')) { $('playback-toggle').textContent = 'Pause'; $('playback-toggle').setAttribute('aria-pressed', 'false'); }
    ['inspect-protocol','inspect-direction','inspect-type','inspect-size','inspect-latency','inspect-operation'].forEach(id => { if ($(id)) $(id).textContent = '—'; });
    if ($('inspector-kind')) $('inspector-kind').textContent = 'EN ATTENTE';
    if ($('event-count')) $('event-count').textContent = '0';
    if ($('event-feed')) $('event-feed').innerHTML = '<div class="empty-state">Initialisation de la simulation…</div>';
    if ($('ue-console')) $('ue-console').innerHTML = '';
    if ($('gnb-console')) $('gnb-console').innerHTML = '';
    if ($('ue-indicator')) $('ue-indicator').classList.add('active');
    if ($('gnb-indicator')) $('gnb-indicator').classList.add('active');
    [
      'm-duration', 'm-latency', 'm-throughput', 'm-bytes', 'm-packets',
      'm-cpu', 'm-accepted', 'm-rejected', 'm-loss', 'm-security-reject-rate'
    ].forEach((id) => {
      if ($(id)) $(id).textContent = '—';
    });
    if ($('result-title')) $('result-title').textContent = 'Simulation en cours';
    if ($('result-summary')) {
      $('result-summary').textContent = 'Les événements et les messages sont ajoutés au fur et à mesure de leur production.';
    }
    if ($('session-state')) {
      $('session-state').textContent = 'ÉTABLISSEMENT';
      $('session-state').style.color = '#287be8';
    }
    scene.clearPackets();
  }

  async function startSimulation() {
    if (activeRun) return;
    resetView();
    runButton.disabled = true;
    runButton.textContent = 'Simulation en cours…';
    if ($('global-status')) $('global-status').textContent = 'Exécution active';

    try {
      const response = await fetch(`/api/run/${selectedScenario}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' }
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Impossible de lancer le scénario.');
      activeRun = data.run_id;
      openEventStream(activeRun);
      await pollRun();
    } catch (error) {
      if ($('result-title')) $('result-title').textContent = 'Erreur';
      if ($('result-summary')) $('result-summary').textContent = error.message;
      if ($('global-status')) $('global-status').textContent = 'Erreur de simulation';
      finishUi(false);
    }
  }

  function openEventStream(runId) {
    closeEventStream();
    eventSource = new EventSource(`/api/run/${runId}/stream`);
    eventSource.onmessage = (message) => {
      try { enqueueEvent(JSON.parse(message.data)); }
      catch (error) { console.error('Événement SSE invalide', error); }
    };
    eventSource.addEventListener('done', () => {
      streamEnded = true;
      closeEventStream();
      if (runCompleted && !eventQueue.length && !playbackPaused) finishUi(!!(completedResult && completedResult.success));
    });
    eventSource.onerror = () => {
      // EventSource réessaie automatiquement tant que le flux est ouvert.
      if (runCompleted) closeEventStream();
    };
  }

  async function pollRun() {
    if (!activeRun) return;
    try {
      const response = await fetch(`/api/run/${activeRun}`);
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Erreur de suivi.');

      if (data.status === 'completed') {
        const result = data.result || {};
        completedResult = result;
        runCompleted = true;
        updateMetrics(result.metrics || {});
        if ($('result-title')) {
          $('result-title').textContent = result.success
            ? 'Simulation réussie'
            : 'Simulation terminée avec anomalie';
        }
        if ($('result-summary')) $('result-summary').textContent = result.summary || 'Exécution terminée.';
        if ($('session-state')) {
          $('session-state').textContent = result.success ? 'SÉCURISÉE' : 'À VÉRIFIER';
          $('session-state').style.color = result.success ? '#15966b' : '#d94d61';
        }
        (result.ue_console || []).forEach((line) => addConsole('ue', line, 'success'));
        (result.gnb_console || []).forEach((line) => addConsole('gnb', line, result.success ? 'success' : 'error'));
        if ($('global-status')) $('global-status').textContent = 'Simulation terminée';
        if (streamEnded && !eventQueue.length && !playbackPaused) finishUi(result.success);
        return;
      }
      if (data.status === 'failed') throw new Error(data.error || 'Échec de la simulation.');
      pollHandle = setTimeout(pollRun, 120);
    } catch (error) {
      if ($('result-title')) $('result-title').textContent = 'Erreur';
      if ($('result-summary')) $('result-summary').textContent = error.message;
      if ($('global-status')) $('global-status').textContent = 'Erreur de suivi';
      finishUi(false);
    }
  }

  function finishUi(success) {
    activeRun = null;
    closeEventStream();
    if (playbackTimer) { clearTimeout(playbackTimer); playbackTimer = null; }
    if (pollHandle) {
      clearTimeout(pollHandle);
      pollHandle = null;
    }
    runButton.disabled = false;
    runButton.innerHTML = '<span>▶</span> Relancer la simulation';
    if ($('ue-indicator')) $('ue-indicator').classList.remove('active');
    if ($('gnb-indicator')) $('gnb-indicator').classList.remove('active');
    if (!success && $('session-state')) $('session-state').textContent = 'ÉCHEC';
  }

  runButton.addEventListener('click', startSimulation);

  if ($('playback-toggle')) {
    $('playback-toggle').addEventListener('click', () => {
      playbackPaused = !playbackPaused;
      $('playback-toggle').textContent = playbackPaused ? 'Reprendre' : 'Pause';
      $('playback-toggle').setAttribute('aria-pressed', String(playbackPaused));
      if (!playbackPaused && eventQueue.length && !playbackTimer) consumeNextEvent();
      else if (!playbackPaused && runCompleted && streamEnded && !eventQueue.length) finishUi(!!(completedResult && completedResult.success));
    });
  }
  if ($('playback-step')) {
    $('playback-step').addEventListener('click', () => {
      if (!eventQueue.length) return;
      playbackPaused = true;
      if ($('playback-toggle')) { $('playback-toggle').textContent = 'Reprendre'; $('playback-toggle').setAttribute('aria-pressed', 'true'); }
      const event = eventQueue.shift();
      seenEvents++;
      displayEvent(event);
      if (runCompleted && streamEnded && !eventQueue.length) finishUi(!!(completedResult && completedResult.success));
    });
  }

  // Scène 3D enrichie : modèles détaillés inspirés de l'autre proposition,
  // mais strictement limitée à l'UE, au canal radio et au gNodeB (sans Core).
  function createScene() {
    const host = $('three-scene');
    if (!window.THREE || !host) return { sendPacket() {}, clearPackets() {}, setView() {} };

    const THREE = window.THREE;
    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0xeaf0f4);
    scene.fog = new THREE.Fog(0xeaf0f4, 27, 58);

    const camera = new THREE.PerspectiveCamera(42, 1, 0.1, 100);
    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.shadowMap.enabled = true;
    renderer.shadowMap.type = THREE.PCFSoftShadowMap;
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    host.innerHTML = '';
    host.appendChild(renderer.domElement);

    const mat = (color, options = {}) => new THREE.MeshStandardMaterial({
      color, roughness: 0.56, metalness: 0.12, ...options
    });
    const addBox = (parent, size, position, material, bevel = false) => {
      const mesh = new THREE.Mesh(new THREE.BoxGeometry(...size), material);
      mesh.position.set(...position);
      mesh.castShadow = true;
      mesh.receiveShadow = true;
      parent.add(mesh);
      return mesh;
    };
    const addEdges = (mesh, color = 0x31445a, opacity = 0.42) => {
      const edges = new THREE.LineSegments(
        new THREE.EdgesGeometry(mesh.geometry),
        new THREE.LineBasicMaterial({ color, transparent: true, opacity })
      );
      mesh.add(edges);
      return edges;
    };

    // Éclairage doux, avec une lumière directionnelle pour donner du volume.
    scene.add(new THREE.HemisphereLight(0xffffff, 0xaebdca, 1.65));
    const sun = new THREE.DirectionalLight(0xffffff, 2.15);
    sun.position.set(-7, 13, 9);
    sun.castShadow = true;
    sun.shadow.mapSize.set(1024, 1024);
    scene.add(sun);
    const fill = new THREE.DirectionalLight(0xd8f3ff, 0.65);
    fill.position.set(8, 7, -5);
    scene.add(fill);

    // Sol circulaire et grille en perspective, comme dans la scène de référence.
    const ground = new THREE.Mesh(
      new THREE.CircleGeometry(24, 80),
      mat(0xe2e9ee, { roughness: 0.96 })
    );
    ground.rotation.x = -Math.PI / 2;
    ground.position.y = -0.045;
    ground.receiveShadow = true;
    scene.add(ground);
    const grid = new THREE.GridHelper(34, 34, 0xb7c6d1, 0xd0dbe2);
    grid.position.y = 0.006;
    grid.material.transparent = true;
    grid.material.opacity = 0.72;
    scene.add(grid);

    // UE : smartphone avec châssis, écran, bordure, écouteur et caméra.
    const ue = new THREE.Group();
    ue.position.set(-5.35, 0, 0.05);
    ue.rotation.y = 0.24;
    scene.add(ue);

    const phoneBody = addBox(ue, [1.02, 1.98, 0.17], [0, 1.08, 0], mat(0x172a46, {
      metalness: 0.48, roughness: 0.29
    }));
    addEdges(phoneBody, 0x0d1c31, 0.8);
    const phoneGlass = addBox(ue, [0.88, 1.78, 0.025], [0, 1.09, 0.099], mat(0xc9edfa, {
      emissive: 0x68b9df, emissiveIntensity: 0.22, roughness: 0.22, metalness: 0.05
    }));
    addBox(ue, [0.25, 0.035, 0.012], [0, 1.89, 0.116], mat(0x31465e));
    const cameraLens = new THREE.Mesh(new THREE.CircleGeometry(0.035, 20), mat(0x24364d, {
      metalness: 0.4, roughness: 0.2
    }));
    cameraLens.position.set(0.31, 1.89, 0.116);
    ue.add(cameraLens);
    const home = new THREE.Mesh(new THREE.CircleGeometry(0.045, 24), mat(0x9bb4c8));
    home.position.set(0, 0.22, 0.116);
    ue.add(home);
    const phoneBase = new THREE.Mesh(
      new THREE.CylinderGeometry(0.78, 0.88, 0.12, 40),
      mat(0x9baebd, { metalness: 0.25 })
    );
    phoneBase.position.y = 0.07;
    phoneBase.receiveShadow = true;
    ue.add(phoneBase);

    // gNodeB : armoire radio, pylône métallique, traverse et panneaux sectoriels.
    const gnb = new THREE.Group();
    gnb.position.set(5.35, 0, 0);
    scene.add(gnb);

    const cabinet = addBox(gnb, [1.75, 0.95, 1.22], [0, 0.53, 0], mat(0xcbd6df, {
      metalness: 0.24, roughness: 0.48
    }));
    addEdges(cabinet, 0x64798c, 0.72);
    const cabinetDoor = addBox(gnb, [0.72, 0.72, 0.025], [-0.38, 0.54, 0.625], mat(0xe8eef3));
    addEdges(cabinetDoor, 0x8b9eae, 0.55);
    const statusLed = new THREE.Mesh(new THREE.SphereGeometry(0.055, 16, 16), mat(0x17a989, {
      emissive: 0x17a989, emissiveIntensity: 1.1
    }));
    statusLed.position.set(0.48, 0.78, 0.65);
    gnb.add(statusLed);

    const mast = new THREE.Mesh(
      new THREE.CylinderGeometry(0.105, 0.19, 5.25, 18),
      mat(0x718493, { metalness: 0.62, roughness: 0.31 })
    );
    mast.position.set(0, 3.55, -0.05);
    mast.castShadow = true;
    gnb.add(mast);
    const mastFoot = new THREE.Mesh(
      new THREE.CylinderGeometry(0.34, 0.48, 0.22, 28), mat(0x9eafbd, { metalness: 0.32 })
    );
    mastFoot.position.set(0, 0.12, -0.05);
    gnb.add(mastFoot);

    const crossbar = addBox(gnb, [1.72, 0.13, 0.16], [0, 5.48, 0], mat(0x3987ad, {
      metalness: 0.35, roughness: 0.35
    }));
    const antennaPanels = [];
    [-0.63, 0, 0.63].forEach((x, index) => {
      const panel = addBox(gnb, [0.34, 1.38, 0.19], [x, 5.82, 0.02], mat(0xe8eef2, {
        metalness: 0.22, roughness: 0.36
      }));
      addEdges(panel, 0x8295a5, 0.8);
      panel.rotation.z = index === 0 ? -0.035 : (index === 2 ? 0.035 : 0);
      antennaPanels.push(panel);
      const bracket = addBox(gnb, [0.08, 0.18, 0.26], [x, 5.12, -0.02], mat(0x7f93a4));
    });
    const beacon = new THREE.Mesh(new THREE.SphereGeometry(0.12, 20, 20), mat(0x12a8b6, {
      emissive: 0x12a8b6, emissiveIntensity: 1.35
    }));
    beacon.position.set(0, 6.62, 0);
    gnb.add(beacon);
    const gnbFoot = new THREE.Mesh(
      new THREE.CylinderGeometry(0.7, 0.86, 0.16, 36), mat(0xc4d1db)
    );
    gnbFoot.position.y = 0.06;
    gnb.add(gnbFoot);

    // Canal radio : arche/portique transparent au milieu et liaison courbe lumineuse.
    const radio = new THREE.Group();
    scene.add(radio);
    const portal = new THREE.Mesh(
      new THREE.TorusGeometry(1.45, 0.055, 14, 72),
      mat(0x7896a9, { metalness: 0.42, roughness: 0.28 })
    );
    portal.rotation.y = Math.PI / 2;
    portal.position.set(0, 2.55, 0);
    radio.add(portal);
    const portalGlass = new THREE.Mesh(
      new THREE.CircleGeometry(1.39, 64),
      new THREE.MeshBasicMaterial({ color: 0xb7d8e7, transparent: true, opacity: 0.12, side: THREE.DoubleSide, depthWrite: false })
    );
    portalGlass.rotation.y = Math.PI / 2;
    portalGlass.position.set(0, 2.55, 0);
    radio.add(portalGlass);

    const radioCurve = new THREE.CatmullRomCurve3([
      new THREE.Vector3(-4.75, 1.8, 0.12),
      new THREE.Vector3(-2.8, 2.55, 0.1),
      new THREE.Vector3(0, 2.8, 0.1),
      new THREE.Vector3(2.8, 2.55, 0.1),
      new THREE.Vector3(4.75, 1.8, 0.12)
    ]);
    const radioLine = new THREE.Mesh(
      new THREE.TubeGeometry(radioCurve, 100, 0.045, 10, false),
      mat(0x36b9d1, { emissive: 0x1a9bb7, emissiveIntensity: 0.48, roughness: 0.25 })
    );
    radio.add(radioLine);

    // Ondes concentriques discrètes près du terminal et de la station.
    const waveRings = [];
    [[-4.9, 2.05], [4.9, 5.55]].forEach(([x, y]) => {
      for (let i = 0; i < 3; i++) {
        const ring = new THREE.Mesh(
          new THREE.RingGeometry(0.72, 0.77, 48),
          new THREE.MeshBasicMaterial({ color: 0x21a8bd, transparent: true, opacity: 0.0, side: THREE.DoubleSide })
        );
        ring.rotation.y = Math.PI / 2;
        ring.position.set(x, y, 0.12);
        ring.userData.phase = i / 3;
        scene.add(ring);
        waveRings.push(ring);
      }
    });

    // Étiquettes flottantes de la scène, sans ajouter de dépendance Three.js.
    const hud = document.createElement('div');
    hud.className = 'scene-hud';
    host.appendChild(hud);
    const makeTag = (title, subtitle, className) => {
      const tag = document.createElement('div');
      tag.className = `scene-tag ${className}`;
      const strong = document.createElement('b');
      strong.textContent = title;
      const small = document.createElement('span');
      small.textContent = subtitle;
      tag.append(strong, small);
      hud.appendChild(tag);
      return tag;
    };
    const tags = [
      { el: makeTag('UE', 'Téléphone · USIM', 'tag-ue'), point: new THREE.Vector3(-5.35, 2.35, 0.15) },
      { el: makeTag('gNodeB', 'Station de base', 'tag-gnb'), point: new THREE.Vector3(5.35, 7.05, 0.05) },
      { el: makeTag('Liaison radio Uu', 'Canal simulé UE ↔ gNodeB', 'tag-radio'), point: new THREE.Vector3(0, 0.72, 0.15) }
    ];

    // Contrôles orbitaux simples : glisser pour tourner, molette pour zoomer.
    const cameraState = { target: new THREE.Vector3(0, 3.0, 0), radius: 19.5, theta: 0.12, phi: 0.30 };
    let currentView = 'overview';
    let dragging = false;
    let lastPointer = { x: 0, y: 0 };
    const clamp = (v, min, max) => Math.max(min, Math.min(max, v));
    function updateCamera() {
      const { target, radius, theta, phi } = cameraState;
      camera.position.set(
        target.x + radius * Math.sin(theta) * Math.cos(phi),
        target.y + radius * Math.sin(phi),
        target.z + radius * Math.cos(theta) * Math.cos(phi)
      );
      camera.lookAt(target);
    }
    function fitCamera() {
      const width = Math.max(host.clientWidth, 1);
      const height = Math.max(host.clientHeight, 1);
      camera.aspect = width / height;
      camera.updateProjectionMatrix();
      renderer.setSize(width, height, false);
      if (currentView === 'ue') {
        cameraState.target.set(-5.25, 1.65, 0);
        cameraState.radius = 8.4;
        cameraState.theta = 0.08;
        cameraState.phi = 0.16;
      } else if (currentView === 'gnb') {
        cameraState.target.set(5.25, 3.25, 0);
        cameraState.radius = 10.2;
        cameraState.theta = 0.08;
        cameraState.phi = 0.16;
      } else {
        cameraState.target.set(0, 3.0, 0);
        const fov = THREE.MathUtils.degToRad(camera.fov);
        const byHeight = 9.0 / (2 * Math.tan(fov / 2));
        const byWidth = 13.8 / (2 * Math.tan(fov / 2) * (width / height));
        cameraState.radius = Math.max(17.5, byHeight, byWidth);
        cameraState.theta = 0.12;
        cameraState.phi = 0.30;
      }
      updateCamera();
    }
    renderer.domElement.style.touchAction = 'pan-y';
    renderer.domElement.addEventListener('pointerdown', (event) => {
      dragging = true;
      lastPointer = { x: event.clientX, y: event.clientY };
      renderer.domElement.setPointerCapture?.(event.pointerId);
    });
    renderer.domElement.addEventListener('pointermove', (event) => {
      if (!dragging || currentView !== 'overview') return;
      const dx = event.clientX - lastPointer.x;
      const dy = event.clientY - lastPointer.y;
      cameraState.theta -= dx * 0.005;
      cameraState.phi = clamp(cameraState.phi + dy * 0.0035, 0.08, 0.85);
      lastPointer = { x: event.clientX, y: event.clientY };
      updateCamera();
    });
    const stopDrag = () => { dragging = false; };
    renderer.domElement.addEventListener('pointerup', stopDrag);
    renderer.domElement.addEventListener('pointercancel', stopDrag);
    renderer.domElement.addEventListener('wheel', (event) => {
      if (currentView !== 'overview') return;
      event.preventDefault();
      cameraState.radius = clamp(cameraState.radius * (1 + Math.sign(event.deltaY) * 0.075), 13, 32);
      updateCamera();
    }, { passive: false });

    // Paquets cubiques avec liseré : cyan chiffré, ambre intégrité, rouge clair/altéré.
    const packetGroup = new THREE.Group();
    scene.add(packetGroup);
    const packets = [];
    function sendPacket(source, destination, color = '#159fca', metadata = {}) {
      const start = source === 'Attaquant' ? 0 : (source === 'gNodeB' ? 4.75 : -4.75);
      const end = destination === 'UE' ? -4.75 : 4.75;
      const tint = new THREE.Color(color);
      const packet = new THREE.Group();
      const encrypted = metadata.protection === 'encrypted' || metadata.encrypted === true || color === '#159fca';
      const geometry = new THREE.BoxGeometry(0.28, 0.28, 0.28);
      const material = new THREE.MeshStandardMaterial({
        color: tint, emissive: tint, emissiveIntensity: 0.9, metalness: 0.18, roughness: 0.28,
        transparent: !encrypted, opacity: encrypted ? 1 : 0.34
      });
      const cube = new THREE.Mesh(geometry, material);
      packet.add(cube);
      const edge = new THREE.LineSegments(
        new THREE.EdgesGeometry(geometry),
        new THREE.LineBasicMaterial({ color: encrypted ? 0xffffff : 0xd62839, transparent: true, opacity: 0.95 })
      );
      packet.add(edge);
      if (metadata.integrity || metadata.mac) {
        const halo = new THREE.Mesh(
          new THREE.TorusGeometry(0.24, 0.025, 8, 28),
          new THREE.MeshBasicMaterial({ color: 0xe09f1f })
        );
        halo.rotation.x = Math.PI / 2;
        packet.add(halo);
      }
      packet.position.set(start, 2.05, 0.35);
      packetGroup.add(packet);
      packets.push({ mesh: packet, start, end, progress: 0, speed: 0.0065 + Math.random() * 0.0015 });
    }
    function clearPackets() {
      while (packets.length) {
        const packet = packets.pop();
        packetGroup.remove(packet.mesh);
        packet.mesh.traverse((child) => {
          if (child.geometry) child.geometry.dispose();
          if (child.material) {
            if (Array.isArray(child.material)) child.material.forEach((m) => m.dispose());
            else child.material.dispose();
          }
        });
      }
    }

    const projected = new THREE.Vector3();
    function positionTags() {
      const rect = host.getBoundingClientRect();
      tags.forEach(({ el, point }) => {
        projected.copy(point).project(camera);
        const x = (projected.x * 0.5 + 0.5) * rect.width;
        const y = (-projected.y * 0.5 + 0.5) * rect.height;
        const visible = projected.z > -1 && projected.z < 1 && x > 0 && x < rect.width && y > 0 && y < rect.height;
        el.style.display = visible ? 'block' : 'none';
        if (visible) el.style.transform = `translate(-50%, -100%) translate(${x}px, ${y}px)`;
      });
    }

    let elapsed = 0;
    function animate() {
      requestAnimationFrame(animate);
      elapsed += 0.012;
      for (let index = packets.length - 1; index >= 0; index--) {
        const packet = packets[index];
        packet.progress += packet.speed;
        if (packet.progress >= 1) {
          packetGroup.remove(packet.mesh);
          packet.mesh.traverse((child) => {
            if (child.geometry) child.geometry.dispose();
            if (child.material) child.material.dispose();
          });
          packets.splice(index, 1);
          continue;
        }
        const t = packet.progress;
        packet.mesh.position.x = packet.start + (packet.end - packet.start) * t;
        packet.mesh.position.y = 2.0 + Math.sin(t * Math.PI) * 1.0;
        packet.mesh.position.z = 0.35 + Math.sin(t * Math.PI * 2) * 0.12;
        packet.mesh.rotation.set(t * 2.2, t * 3.2, t * 1.4);
      }
      waveRings.forEach((ring) => {
        const phase = (elapsed * 0.22 + ring.userData.phase) % 1;
        const scale = 0.7 + phase * 1.35;
        ring.scale.setScalar(scale);
        ring.material.opacity = (1 - phase) * 0.28;
      });
      beacon.material.emissiveIntensity = 0.8 + Math.sin(elapsed * 2.4) * 0.28;
      statusLed.material.emissiveIntensity = 0.75 + Math.sin(elapsed * 2.0) * 0.2;
      ue.rotation.y = 0.24 + Math.sin(elapsed * 0.55) * 0.018;
      portal.rotation.z = Math.sin(elapsed * 0.28) * 0.035;
      positionTags();
      renderer.render(scene, camera);
    }

    fitCamera();
    const observer = new ResizeObserver(fitCamera);
    observer.observe(host);
    animate();

    return {
      sendPacket,
      clearPackets,
      setView(name) {
        currentView = ['ue', 'gnb'].includes(name) ? name : 'overview';
        document.querySelectorAll('[data-view]').forEach((button) => {
          button.classList.toggle('active', button.dataset.view === currentView || (currentView === 'overview' && button.dataset.view === 'overview'));
        });
        fitCamera();
      }
    };
  }

  const scene = createScene();
  document.querySelectorAll('[data-view]').forEach(button => button.addEventListener('click', () => {
    document.querySelectorAll('[data-view]').forEach(item => item.classList.toggle('active', item === button));
    scene.setView(button.dataset.view);
  }));
})();
