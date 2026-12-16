import React, { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';

export type FocusNodeId = 'overview' | 'campus-suite' | 'bohor' | 'sebakit' | 'bikribolt';

interface NodeMeta {
  id: FocusNodeId;
  label: string;
  subtitle: string;
  color: number;
  position: [number, number, number];
}

const PRODUCT_NODES: NodeMeta[] = [
  {
    id: 'campus-suite',
    label: 'Campus Suite',
    subtitle: 'Education Management',
    color: 0x3b82f6,
    position: [-2.6, 0.65, 1.3],
  },
  {
    id: 'bohor',
    label: 'Bohor',
    subtitle: 'Fleet & Transport',
    color: 0x8b5cf6,
    position: [2.6, 0.65, 1.3],
  },
  {
    id: 'sebakit',
    label: 'Sebakit',
    subtitle: 'Clinic & Healthcare',
    color: 0x10b981,
    position: [-2.4, 0.75, -1.7],
  },
  {
    id: 'bikribolt',
    label: 'BikriBolt',
    subtitle: 'eCommerce Management',
    color: 0x38bdf8,
    position: [2.4, 0.75, -1.7],
  },
];

// Pre-allocated scratch math helpers (zero GC inside animation loop)
const _camTarget = new THREE.Vector3();
const _lookTarget = new THREE.Vector3();

function detectSoftwareWebGL(): boolean {
  try {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl2');
    if (!gl) return true;
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    const param = ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER;
    const gpu = String(gl.getParameter(param));
    gl.getExtension('WEBGL_lose_context')?.loseContext();
    return /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu);
  } catch {
    return true;
  }
}

function createRadialShadowTexture(): THREE.CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 256;
  canvas.height = 256;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    const grad = ctx.createRadialGradient(128, 128, 12, 128, 128, 124);
    grad.addColorStop(0, 'rgba(0, 0, 0, 0.58)');
    grad.addColorStop(0.55, 'rgba(0, 0, 0, 0.22)');
    grad.addColorStop(1, 'rgba(0, 0, 0, 0)');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, 256, 256);
  }
  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  return tex;
}

function createGridTexture(anisotropy: number): THREE.CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 512;
  canvas.height = 512;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.fillStyle = '#0b0e15';
    ctx.fillRect(0, 0, 512, 512);
    ctx.strokeStyle = 'rgba(59, 130, 246, 0.16)';
    ctx.lineWidth = 2;
    const step = 64;
    for (let i = 0; i <= 512; i += step) {
      ctx.beginPath();
      ctx.moveTo(i, 0);
      ctx.lineTo(i, 512);
      ctx.stroke();
      ctx.beginPath();
      ctx.moveTo(0, i);
      ctx.lineTo(512, i);
      ctx.stroke();
    }
  }
  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.wrapS = THREE.RepeatWrapping;
  tex.wrapT = THREE.RepeatWrapping;
  tex.repeat.set(8, 8);
  tex.anisotropy = anisotropy;
  return tex;
}

function createRoundedRectShape(width: number, height: number, radius: number): THREE.Shape {
  const hw = width / 2;
  const hh = height / 2;
  const r = Math.min(radius, hw, hh);
  const shape = new THREE.Shape();
  shape.moveTo(-hw + r, -hh);
  shape.lineTo(hw - r, -hh);
  shape.quadraticCurveTo(hw, -hh, hw, -hh + r);
  shape.lineTo(hw, hh - r);
  shape.quadraticCurveTo(hw, hh, hw - r, hh);
  shape.lineTo(-hw + r, hh);
  shape.quadraticCurveTo(-hw, hh, -hw, hh - r);
  shape.lineTo(-hw, -hh + r);
  shape.quadraticCurveTo(-hw, -hh, -hw + r, -hh);
  return shape;
}

function createBrandMedallionTexture(
  anisotropy: number,
  onImageLoaded: () => void
): { texture: THREE.CanvasTexture; cancel: () => void } {
  const w = 1024;
  const h = 288;
  const canvas = document.createElement('canvas');
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext('2d');

  const paintPlateBase = () => {
    if (!ctx) return;
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, w, h);
    ctx.strokeStyle = 'rgba(15, 23, 42, 0.14)';
    ctx.lineWidth = 4;
    ctx.strokeRect(10, 10, w - 20, h - 20);
  };

  paintPlateBase();
  if (ctx) {
    ctx.fillStyle = '#04182b';
    ctx.font = '700 68px Outfit, Plus Jakarta Sans, sans-serif';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText('SAMGROVE', w / 2, h / 2 - 12);
    ctx.fillStyle = '#0f766e';
    ctx.font = '600 22px Plus Jakarta Sans, sans-serif';
    ctx.fillText('BUILDING TECHNOLOGY THAT GROWS', w / 2, h / 2 + 46);
  }

  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  texture.anisotropy = anisotropy;
  texture.needsUpdate = true;

  let cancelled = false;
  const img = new Image();
  img.decoding = 'async';
  img.onload = () => {
    if (cancelled || !ctx) return;
    paintPlateBase();
    const padX = 48;
    const padY = 26;
    const maxW = w - padX * 2;
    const maxH = h - padY * 2;
    const imgRatio = (img.naturalWidth || 1173) / (img.naturalHeight || 322);
    let drawW = maxW;
    let drawH = drawW / imgRatio;
    if (drawH > maxH) {
      drawH = maxH;
      drawW = drawH * imgRatio;
    }
    const dx = (w - drawW) / 2;
    const dy = (h - drawH) / 2;
    ctx.drawImage(img, dx, dy, drawW, drawH);
    texture.needsUpdate = true;
    onImageLoaded();
  };
  img.onerror = () => {
    // Keep clean typographic plate fallback on load failure
  };
  img.src = '/assets/aistudio/samgrove_logo_whiteBG_5fe220cb.png';

  return {
    texture,
    cancel: () => {
      cancelled = true;
      img.onload = null;
      img.onerror = null;
    },
  };
}

export const EcosystemHeroCanvas: React.FC<{
  onSelectProduct?: (slug: FocusNodeId) => void;
}> = ({ onSelectProduct }) => {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const [focusId, setFocusId] = useState<FocusNodeId>('overview');
  const [motionPaused, setMotionPaused] = useState<boolean>(() =>
    typeof window !== 'undefined'
      ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
      : false
  );
  const [controlsCollapsed, setControlsCollapsed] = useState(false);
  const [logoTextureLoaded, setLogoTextureLoaded] = useState(false);

  const focusRef = useRef<FocusNodeId>('overview');
  const pausedRef = useRef<boolean>(motionPaused);
  const dragAngleRef = useRef<number>(0);

  useEffect(() => {
    focusRef.current = focusId;
    onSelectProduct?.(focusId);
  }, [focusId, onSelectProduct]);

  useEffect(() => {
    pausedRef.current = motionPaused;
  }, [motionPaused]);

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    const isSoftwareGl = detectSoftwareWebGL();
    const width = container.clientWidth || 800;
    const height = container.clientHeight || 520;

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x090b10);
    scene.fog = new THREE.FogExp2(0x090b10, 0.055);

    const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 60);
    camera.position.set(0, 3.2, 7.6);
    camera.lookAt(0, 0.9, 0);

    const renderer = new THREE.WebGLRenderer({
      antialias: !isSoftwareGl,
      powerPreference: 'high-performance',
    });
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.1;
    renderer.setPixelRatio(isSoftwareGl ? 1 : Math.min(window.devicePixelRatio, 2));
    renderer.setSize(width, height, false);
    renderer.domElement.style.width = '100%';
    renderer.domElement.style.height = '100%';
    renderer.domElement.style.display = 'block';
    renderer.shadowMap.enabled = !isSoftwareGl;
    renderer.shadowMap.type = THREE.PCFSoftShadowMap;
    container.appendChild(renderer.domElement);

    const pmremGenerator = new THREE.PMREMGenerator(renderer);
    const envTex = pmremGenerator.fromScene(new RoomEnvironment(), 0.04).texture;
    scene.environment = envTex;
    pmremGenerator.dispose();

    // Lighting rig: warm directional key + cool hemisphere fill + subtle rim
    const hemiLight = new THREE.HemisphereLight(0x93c5fd, 0x0f172a, 1.15);
    scene.add(hemiLight);

    const keyLight = new THREE.DirectionalLight(0xfff1e0, 2.4);
    keyLight.position.set(5, 8, 5);
    if (!isSoftwareGl) {
      keyLight.castShadow = true;
      keyLight.shadow.mapSize.set(1024, 1024);
      keyLight.shadow.camera.near = 1;
      keyLight.shadow.camera.far = 25;
      keyLight.shadow.camera.left = -6;
      keyLight.shadow.camera.right = 6;
      keyLight.shadow.camera.top = 6;
      keyLight.shadow.camera.bottom = -6;
      keyLight.shadow.bias = -0.0005;
      keyLight.shadow.normalBias = 0.02;
    }
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0x6366f1, 1.2);
    rimLight.position.set(-6, 4, -5);
    scene.add(rimLight);

    // Architectural floor plane with crisp procedural grid texture
    const maxAniso = renderer.capabilities.getMaxAnisotropy();
    const gridTex = createGridTexture(maxAniso);
    const floorMat = new THREE.MeshStandardMaterial({
      color: 0xffffff,
      map: gridTex,
      roughness: 0.85,
      metalness: 0.15,
    });
    const floorGeo = new THREE.PlaneGeometry(36, 36);
    const floor = new THREE.Mesh(floorGeo, floorMat);
    floor.rotation.x = -Math.PI / 2;
    floor.position.y = 0;
    floor.receiveShadow = !isSoftwareGl;
    scene.add(floor);

    // Grounded InstancedMesh architectural lattice markers (64 nodes)
    const nodeGeo = new THREE.CylinderGeometry(0.035, 0.035, 0.04, 12);
    const nodeMat = new THREE.MeshStandardMaterial({
      color: 0x3b82f6,
      roughness: 0.35,
      metalness: 0.7,
    });
    const latticeCount = 64;
    const latticeMesh = new THREE.InstancedMesh(nodeGeo, nodeMat, latticeCount);
    const dummy = new THREE.Object3D();
    let idx = 0;
    for (let gx = -4; gx < 4; gx++) {
      for (let gz = -4; gz < 4; gz++) {
        dummy.position.set(gx * 1.4 + 0.7, 0.02, gz * 1.4 + 0.7);
        const s = 0.85 + ((Math.abs(gx + gz) % 3) * 0.1);
        dummy.scale.set(s, 1, s);
        dummy.updateMatrix();
        latticeMesh.setMatrixAt(idx++, dummy.matrix);
      }
    }
    latticeMesh.computeBoundingSphere();
    scene.add(latticeMesh);

    // Contact shadow grounding disc beneath central tower
    const shadowTex = createRadialShadowTexture();
    const shadowDisc = new THREE.Mesh(
      new THREE.CircleGeometry(2.1, 40),
      new THREE.MeshBasicMaterial({
        map: shadowTex,
        transparent: true,
        depthWrite: false,
        opacity: 0.65,
      })
    );
    shadowDisc.rotation.x = -Math.PI / 2;
    shadowDisc.position.y = 0.015;
    scene.add(shadowDisc);

    // Composite 7-Part Procedural Central SAMGROVE Licensing Core
    const coreGroup = new THREE.Group();
    coreGroup.position.set(0, 0, 0);
    scene.add(coreGroup);

    const obsidianMat = new THREE.MeshStandardMaterial({
      color: 0x131824,
      roughness: 0.72,
      metalness: 0.25,
    });
    const titaniumMat = new THREE.MeshStandardMaterial({
      color: 0x94a3b8,
      roughness: 0.22,
      metalness: 0.9,
    });
    const cobaltAccentMat = new THREE.MeshStandardMaterial({
      color: 0x3b82f6,
      roughness: 0.28,
      metalness: 0.75,
      emissive: 0x1d4ed8,
      emissiveIntensity: 0.35,
    });
    const crystalMat = new THREE.MeshPhysicalMaterial({
      color: 0x60a5fa,
      roughness: 0.08,
      metalness: 0.1,
      clearcoat: 1.0,
      transmission: isSoftwareGl ? 0 : 0.75,
      transparent: true,
      opacity: isSoftwareGl ? 0.65 : 1.0,
      ior: 1.65,
    });

    // Part 1: Base octagonal plinth (bottom-center grounded at y = 0)
    const plinthGeo = new THREE.CylinderGeometry(1.18, 1.36, 0.24, 8);
    const plinth = new THREE.Mesh(plinthGeo, obsidianMat);
    plinth.position.y = 0.12;
    plinth.castShadow = !isSoftwareGl;
    coreGroup.add(plinth);

    // Part 2: Mid collar step
    const collarGeo = new THREE.CylinderGeometry(0.86, 0.98, 0.16, 24);
    const collar = new THREE.Mesh(collarGeo, titaniumMat);
    collar.position.y = 0.32;
    coreGroup.add(collar);

    // Part 3: Tapered central pedestal riser + side buttress struts seating the brand plaque cleanly
    const pylonGeo = new THREE.CylinderGeometry(0.16, 0.32, 0.56, 24);
    const centralRiser = new THREE.Mesh(pylonGeo, obsidianMat);
    centralRiser.position.y = 0.66;
    coreGroup.add(centralRiser);

    const strutGeo = new THREE.BoxGeometry(0.12, 0.52, 0.12);
    for (const side of [-1, 1]) {
      const strut = new THREE.Mesh(strutGeo, titaniumMat);
      strut.position.set(side * 0.64, 0.64, 0);
      strut.rotation.z = side * 0.18;
      coreGroup.add(strut);
    }

    // Part 4: Lower horizontal telemetry gimbal ring (orbits cleanly below the brand plaque)
    const outerGimbalGeo = new THREE.TorusGeometry(1.46, 0.032, 16, 72);
    const outerGimbal = new THREE.Mesh(outerGimbalGeo, titaniumMat);
    outerGimbal.position.y = 0.58;
    outerGimbal.rotation.x = Math.PI * 0.48;
    coreGroup.add(outerGimbal);

    // Part 5: Cobalt halo ring framing the outer perimeter of the brand medallion without crossing its face
    const innerGimbalGeo = new THREE.TorusGeometry(1.34, 0.024, 16, 64);
    const innerGimbal = new THREE.Mesh(innerGimbalGeo, cobaltAccentMat);
    innerGimbal.position.y = 1.25;
    innerGimbal.rotation.x = 0.05;
    coreGroup.add(innerGimbal);

    // Part 6: Central SAMGROVE Architectural Brand Medallion (Middle Area Focal Point)
    const brandPlaqueGroup = new THREE.Group();
    brandPlaqueGroup.position.set(0, 1.25, 0);
    coreGroup.add(brandPlaqueGroup);

    const plaqueBezelShape = createRoundedRectShape(2.14, 0.64, 0.08);
    const plaqueBezelGeo = new THREE.ExtrudeGeometry(plaqueBezelShape, {
      depth: 0.055,
      bevelEnabled: true,
      bevelThickness: 0.016,
      bevelSize: 0.016,
      bevelSegments: 2,
    });
    plaqueBezelGeo.center();
    const plaqueBezel = new THREE.Mesh(plaqueBezelGeo, titaniumMat);
    plaqueBezel.castShadow = !isSoftwareGl;
    brandPlaqueGroup.add(plaqueBezel);

    const emeraldTrimMat = new THREE.MeshStandardMaterial({
      color: 0x10b981,
      roughness: 0.25,
      metalness: 0.65,
      emissive: 0x059669,
      emissiveIntensity: 0.3,
    });
    const trimBarGeo = new THREE.BoxGeometry(1.96, 0.022, 0.095);
    const topTrim = new THREE.Mesh(trimBarGeo, emeraldTrimMat);
    topTrim.position.y = 0.325;
    brandPlaqueGroup.add(topTrim);
    const bottomTrim = new THREE.Mesh(trimBarGeo, cobaltAccentMat);
    bottomTrim.position.y = -0.325;
    brandPlaqueGroup.add(bottomTrim);

    const brandTexHandle = createBrandMedallionTexture(maxAniso, () => {
      setLogoTextureLoaded(true);
      if (!disposed) {
        renderer.render(scene, camera);
      }
    });
    const logoFaceMat = new THREE.MeshStandardMaterial({
      color: 0xffffff,
      map: brandTexHandle.texture,
      emissive: 0xffffff,
      emissiveMap: brandTexHandle.texture,
      emissiveIntensity: 0.68,
      roughness: 0.22,
      metalness: 0.04,
      polygonOffset: true,
      polygonOffsetFactor: -1,
      polygonOffsetUnits: -1,
    });
    const logoFaceGeo = new THREE.PlaneGeometry(2.02, 0.568);
    const frontLogoFace = new THREE.Mesh(logoFaceGeo, logoFaceMat);
    frontLogoFace.position.z = 0.048;
    brandPlaqueGroup.add(frontLogoFace);

    const backLogoFace = new THREE.Mesh(logoFaceGeo, logoFaceMat);
    backLogoFace.position.z = -0.048;
    backLogoFace.rotation.y = Math.PI;
    brandPlaqueGroup.add(backLogoFace);

    // Part 7: Upper faceted sapphire Licensing Core Crown above the brand medallion
    const coreCrystalGeo = new THREE.OctahedronGeometry(0.24, 0);
    const coreCrystal = new THREE.Mesh(coreCrystalGeo, crystalMat);
    coreCrystal.position.y = 2.04;
    coreGroup.add(coreCrystal);

    const crownGeo = new THREE.TorusGeometry(0.38, 0.02, 12, 48);
    const crown = new THREE.Mesh(crownGeo, titaniumMat);
    crown.rotation.x = Math.PI / 2;
    crown.position.y = 2.04;
    coreGroup.add(crown);

    // 4 Satellite Composite SaaS Product Modules + Curved Conduit Tubes
    const satelliteMeshes: Array<{ group: THREE.Group; prism: THREE.Mesh; meta: NodeMeta }> = [];
    const disposables: Array<{ dispose: () => void }> = [
      gridTex,
      shadowTex,
      brandTexHandle.texture,
      floorGeo,
      floorMat,
      nodeGeo,
      nodeMat,
      obsidianMat,
      titaniumMat,
      cobaltAccentMat,
      emeraldTrimMat,
      crystalMat,
      logoFaceMat,
      plinthGeo,
      collarGeo,
      pylonGeo,
      strutGeo,
      outerGimbalGeo,
      innerGimbalGeo,
      plaqueBezelGeo,
      trimBarGeo,
      logoFaceGeo,
      coreCrystalGeo,
      crownGeo,
      envTex,
    ];

    PRODUCT_NODES.forEach((meta) => {
      const satGroup = new THREE.Group();
      satGroup.position.set(meta.position[0], 0, meta.position[2]);

      const ped = new THREE.Mesh(new THREE.CylinderGeometry(0.36, 0.44, 0.18, 16), obsidianMat);
      ped.position.y = 0.09;
      satGroup.add(ped);

      const casing = new THREE.Mesh(new THREE.CylinderGeometry(0.28, 0.32, 0.24, 16), titaniumMat);
      casing.position.y = 0.3;
      satGroup.add(casing);

      const accentMat = new THREE.MeshStandardMaterial({
        color: meta.color,
        roughness: 0.2,
        metalness: 0.65,
        emissive: meta.color,
        emissiveIntensity: 0.35,
      });
      disposables.push(accentMat);

      const prism = new THREE.Mesh(new THREE.OctahedronGeometry(0.22, 0), accentMat);
      prism.position.y = meta.position[1] + 0.15;
      satGroup.add(prism);

      // Contact shadow under satellite
      const satShadow = new THREE.Mesh(
        new THREE.CircleGeometry(0.65, 24),
        new THREE.MeshBasicMaterial({
          map: shadowTex,
          transparent: true,
          depthWrite: false,
          opacity: 0.5,
        })
      );
      satShadow.rotation.x = -Math.PI / 2;
      satShadow.position.y = 0.015;
      satGroup.add(satShadow);

      scene.add(satGroup);
      satelliteMeshes.push({ group: satGroup, prism, meta });

      // Curved TubeGeometry conduit linking core to product module
      const curve = new THREE.CatmullRomCurve3([
        new THREE.Vector3(0, 0.22, 0),
        new THREE.Vector3(meta.position[0] * 0.45, 0.08, meta.position[2] * 0.45),
        new THREE.Vector3(meta.position[0] * 0.82, 0.18, meta.position[2] * 0.82),
        new THREE.Vector3(meta.position[0], 0.24, meta.position[2]),
      ]);
      const tubeGeo = new THREE.TubeGeometry(curve, 24, 0.024, 8, false);
      const tubeMesh = new THREE.Mesh(tubeGeo, accentMat);
      scene.add(tubeMesh);
      disposables.push(tubeGeo);
    });

    if (!isSoftwareGl) {
      renderer.compile(scene, camera);
    }

    // Pointer drag interaction
    let isDragging = false;
    let lastPointerX = 0;
    const onPointerDown = (e: PointerEvent) => {
      isDragging = true;
      lastPointerX = e.clientX;
    };
    const onPointerMove = (e: PointerEvent) => {
      if (!isDragging) return;
      const dx = e.clientX - lastPointerX;
      lastPointerX = e.clientX;
      dragAngleRef.current += dx * 0.006;
    };
    const onPointerUp = () => {
      isDragging = false;
    };

    const domEl = renderer.domElement;
    domEl.addEventListener('pointerdown', onPointerDown);
    window.addEventListener('pointermove', onPointerMove);
    window.addEventListener('pointerup', onPointerUp);

    const onResize = () => {
      if (!container) return;
      const w = container.clientWidth || 320;
      const h = container.clientHeight || 380;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h, false);
    };
    const resizeObserver = new ResizeObserver(onResize);
    resizeObserver.observe(container);
    window.addEventListener('resize', onResize);

    // Render loop with mandatory afterDraw pacing for software WebGL
    let disposed = false;
    let frameId = 0;
    let lastTime = performance.now();
    let elapsed = 0;
    const currentCamPos = camera.position.clone();
    const currentLookAt = new THREE.Vector3(0, 0.9, 0);

    function afterDraw(cb: () => void) {
      const gl = renderer.getContext() as WebGL2RenderingContext;
      const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
      gl.flush();
      const poll = () => {
        if (disposed) return;
        const state = sync ? gl.getSyncParameter(sync, gl.SYNC_STATUS) : gl.SIGNALED;
        if (state === gl.UNSIGNALED) {
          frameId = window.setTimeout(poll, 5);
        } else {
          if (sync) gl.deleteSync(sync);
          frameId = window.setTimeout(cb, 80);
        }
      };
      frameId = window.setTimeout(poll, 5);
    }

    function tick() {
      if (disposed) return;
      const now = performance.now();
      const dt = Math.min((now - lastTime) / 1000, 0.1);
      lastTime = now;

      if (!pausedRef.current) {
        elapsed += dt;
        outerGimbal.rotation.z += dt * 0.28;
        innerGimbal.rotation.y = Math.sin(elapsed * 0.45) * 0.14;
        brandPlaqueGroup.position.y = 1.25 + Math.sin(elapsed * 1.2) * 0.015;
        brandPlaqueGroup.rotation.y = Math.sin(elapsed * 0.55) * 0.1;
        coreCrystal.rotation.y += dt * 0.6;
        coreCrystal.position.y = 2.04 + Math.sin(elapsed * 1.4) * 0.03;
        satelliteMeshes.forEach((sat, i) => {
          sat.prism.rotation.y += dt * 0.6;
          sat.prism.position.y = sat.meta.position[1] + 0.15 + Math.sin(elapsed * 1.5 + i) * 0.03;
        });
      }

      // Smooth damped camera target based on selected product node or overview
      const activeFocus = focusRef.current;
      if (activeFocus === 'overview') {
        const orbitAngle = dragAngleRef.current + (pausedRef.current ? 0 : elapsed * 0.12);
        _camTarget.set(Math.sin(orbitAngle) * 7.6, 3.15, Math.cos(orbitAngle) * 7.6);
        _lookTarget.set(0, 0.95, 0);
      } else {
        const node = PRODUCT_NODES.find((n) => n.id === activeFocus) ?? PRODUCT_NODES[0];
        _camTarget.set(node.position[0] * 1.55, 2.15, node.position[2] * 1.55 + 2.4);
        _lookTarget.set(node.position[0] * 0.85, 0.75, node.position[2] * 0.85);
      }

      const lambda = isSoftwareGl ? 10 : 5;
      const factor = 1 - Math.exp(-lambda * dt);
      currentCamPos.lerp(_camTarget, factor);
      currentLookAt.lerp(_lookTarget, factor);
      camera.position.copy(currentCamPos);
      camera.lookAt(currentLookAt);

      renderer.render(scene, camera);

      if (isSoftwareGl) {
        afterDraw(tick);
      } else {
        frameId = requestAnimationFrame(tick);
      }
    }

    renderer.render(scene, camera);

    if (isSoftwareGl) {
      afterDraw(tick);
    } else {
      frameId = requestAnimationFrame(tick);
    }

    return () => {
      disposed = true;
      brandTexHandle.cancel();
      cancelAnimationFrame(frameId);
      clearTimeout(frameId);
      domEl.removeEventListener('pointerdown', onPointerDown);
      window.removeEventListener('pointermove', onPointerMove);
      window.removeEventListener('pointerup', onPointerUp);
      window.removeEventListener('resize', onResize);
      resizeObserver.disconnect();
      disposables.forEach((d) => d.dispose());
      renderer.dispose();
      if (domEl.parentNode === container) {
        container.removeChild(domEl);
      }
    };
  }, []);

  return (
    <div className="relative h-full w-full overflow-hidden rounded-2xl border border-white/10 bg-[#090B10]">
      <div
        ref={mountRef}
        data-testid="ecosystem-3d-canvas"
        data-logo-loaded={logoTextureLoaded ? 'true' : 'false'}
        aria-label="Interactive 3D SAMGROVE Multi-Tenant and Central Licensing Architecture"
        className="h-full w-full cursor-grab active:cursor-grabbing"
      />

      {/* Compact Collapsible Bottom Control Dock (solid/rgba surface, no backdrop-filter over WebGL) */}
      <div className="pointer-events-none absolute inset-x-0 bottom-3 flex flex-col items-center px-3">
        <button
          type="button"
          onClick={() => setControlsCollapsed((prev) => !prev)}
          className="pointer-events-auto mb-1.5 rounded-t-md border border-b-0 border-white/10 bg-[#0E121B]/95 px-3 py-1 text-[11px] font-medium text-slate-300 hover:text-white"
        >
          {controlsCollapsed ? 'Show 3D Controls' : 'Hide 3D Controls'}
        </button>

        {!controlsCollapsed && (
          <div className="pointer-events-auto flex max-w-full flex-wrap items-center justify-center gap-1.5 rounded-xl border border-white/10 bg-[#0E121B]/95 px-3 py-2 shadow-lg">
            <button
              type="button"
              onClick={() => setFocusId('overview')}
              className={`whitespace-nowrap rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                focusId === 'overview'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-300 hover:bg-white/5 hover:text-white'
              }`}
            >
              Core Overview
            </button>
            {PRODUCT_NODES.map((node) => (
              <button
                key={node.id}
                type="button"
                onClick={() => setFocusId(node.id)}
                className={`whitespace-nowrap rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                  focusId === node.id
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-300 hover:bg-white/5 hover:text-white'
                }`}
              >
                {node.label}
              </button>
            ))}
            <span className="mx-1 h-4 w-px bg-white/10" aria-hidden="true" />
            <button
              type="button"
              onClick={() => setMotionPaused((prev) => !prev)}
              className="whitespace-nowrap rounded-md border border-white/10 px-2.5 py-1 text-xs font-medium text-slate-300 hover:bg-white/5 hover:text-white"
            >
              {motionPaused ? 'Resume Orbit' : 'Pause Orbit'}
            </button>
          </div>
        )}
      </div>
    </div>
  );
};
