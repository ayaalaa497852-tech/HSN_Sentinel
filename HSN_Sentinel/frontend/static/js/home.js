/* Landing page: the 3D sentinel core (original design) and two real counters from the demo run. */
(function () {
  "use strict";
  fetch("/api/runs?limit=10").then((r) => r.json()).then(async (body) => {
    let events = 0, threats = 0;
    for (const run of body.data) {
      const s = (await (await fetch("/api/dashboard/stats?run_id=" + encodeURIComponent(run.run_id))).json()).data;
      events += s.events || 0; threats += s.detections || 0;
    }
    document.getElementById("hEvents").textContent = events.toLocaleString();
    document.getElementById("hThreats").textContent = threats.toLocaleString();
  }).catch(() => {});

  const canvas = document.getElementById("guardian");
  if (!window.THREE) return;
  const T = window.THREE;
  let renderer;
  try { renderer = new T.WebGLRenderer({ canvas: canvas, antialias: true, alpha: true }); } catch (e) { return; }
  renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
  renderer.toneMapping = T.ACESFilmicToneMapping;
  const scene = new T.Scene();
  const camera = new T.PerspectiveCamera(35, 1, 0.1, 100);
  camera.position.set(0, 0.5, 9.4); camera.lookAt(0, -0.15, 0);

  // Studio environment: soft light panels give the black metal its reflections.
  const studio = new T.Scene();
  studio.background = new T.Color(0x0a0304);
  [[0xffffff, 5, 3, 4, 3, 1.5], [0xff1030, 7, -5, 1, 1, 4], [0xff3050, 5, 5, -1, -2, 4], [0x401018, 2, 0, -5, 0, 6]].forEach((p) => {
    const panel = new T.Mesh(new T.PlaneGeometry(p[5], p[5]), new T.MeshBasicMaterial({ color: new T.Color(p[0]).multiplyScalar(p[1]), side: T.DoubleSide }));
    panel.position.set(p[2], p[3], p[4]); panel.lookAt(0, 0, 0); studio.add(panel);
  });
  scene.environment = new T.PMREMGenerator(renderer).fromScene(studio, 0.04).texture;

  const black = new T.MeshPhysicalMaterial({ color: 0x17141a, metalness: 0.95, roughness: 0.18, clearcoat: 1 });
  const red = new T.MeshBasicMaterial({ color: 0xff2440 });
  const core = new T.Group(); scene.add(core);
  core.add(new T.Mesh(new T.SphereGeometry(1.28, 96, 64), black));
  // Faceted armour cage around the sphere.
  const cage = new T.LineSegments(new T.EdgesGeometry(new T.IcosahedronGeometry(1.62, 1)), new T.LineBasicMaterial({ color: 0xff2440, transparent: true, opacity: 0.28 }));
  core.add(cage);
  // The eye: a lens with concentric rings.
  const eye = new T.Group(); eye.position.z = 1.24; core.add(eye);
  const socket = new T.Mesh(new T.TorusGeometry(0.46, 0.09, 24, 80), black); eye.add(socket);
  eye.add(new T.Mesh(new T.TorusGeometry(0.34, 0.022, 16, 80), red));
  const pupil = new T.Mesh(new T.SphereGeometry(0.17, 32, 32), red); pupil.position.z = 0.04; eye.add(pupil);
  const glowCanvas = document.createElement("canvas"); glowCanvas.width = glowCanvas.height = 128;
  const g = glowCanvas.getContext("2d"), grad = g.createRadialGradient(64, 64, 0, 64, 64, 64);
  grad.addColorStop(0, "rgba(255,60,80,.95)"); grad.addColorStop(0.35, "rgba(255,20,50,.35)"); grad.addColorStop(1, "rgba(255,0,30,0)");
  g.fillStyle = grad; g.fillRect(0, 0, 128, 128);
  const glow = new T.Sprite(new T.SpriteMaterial({ map: new T.CanvasTexture(glowCanvas), blending: T.AdditiveBlending, depthWrite: false }));
  glow.scale.set(1.7, 1.7, 1); glow.position.z = 0.15; eye.add(glow);

  const rings = [[2.05, 1.25, 0.2], [2.35, 1.75, -0.35]].map((r) => {
    const ring = new T.Group(); ring.rotation.set(r[1], r[2], 0);
    ring.add(new T.Mesh(new T.TorusGeometry(r[0], 0.028, 12, 160), black));
    const bead = new T.Mesh(new T.SphereGeometry(0.07, 16, 16), red); bead.position.x = r[0]; ring.add(bead);
    scene.add(ring); return ring;
  });
  // Platform.
  [[1.9, -2.2, 0.035], [1.35, -2.16, 0.018], [2.4, -2.26, 0.012]].forEach((p) => {
    const m = new T.Mesh(new T.TorusGeometry(p[0], p[2], 8, 128), red); m.rotation.x = Math.PI / 2; m.position.y = p[1]; scene.add(m);
  });
  const disc = new T.Mesh(new T.CylinderGeometry(1.85, 2.0, 0.16, 96), black); disc.position.y = -2.32; scene.add(disc);
  const dots = new Float32Array(600);
  for (let i = 0; i < 600; i += 3) { dots[i] = (Math.random() - 0.5) * 9; dots[i + 1] = (Math.random() - 0.5) * 6; dots[i + 2] = (Math.random() - 0.5) * 4 - 1; }
  const geo = new T.BufferGeometry(); geo.setAttribute("position", new T.BufferAttribute(dots, 3));
  const dust = new T.Points(geo, new T.PointsMaterial({ color: 0xff4458, size: 0.025, transparent: true, opacity: 0.7 })); scene.add(dust);

  let mx = 0, my = 0;
  window.addEventListener("pointermove", (e) => { mx = e.clientX / window.innerWidth - 0.5; my = e.clientY / window.innerHeight - 0.5; });
  const still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  function frame(ms) {
    const w = canvas.clientWidth, h = canvas.clientHeight;
    if (canvas.width !== Math.round(w * renderer.getPixelRatio())) { renderer.setSize(w, h, false); camera.aspect = w / h; camera.updateProjectionMatrix(); }
    const t = still ? 0 : ms / 1000;
    core.position.y = Math.sin(t * 1.1) * 0.12;
    core.rotation.y += (mx * 0.9 - 0.18 - core.rotation.y) * 0.05;
    core.rotation.x += (my * 0.5 - core.rotation.x) * 0.05;
    cage.rotation.y = t * 0.12;
    rings[0].rotation.z = t * 0.5; rings[1].rotation.z = -t * 0.32;
    dust.rotation.y = t * 0.03;
    glow.material.opacity = 0.8 + Math.sin(t * 2.4) * 0.2;
    renderer.render(scene, camera);
    requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);
})();
