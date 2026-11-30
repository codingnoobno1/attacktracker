"use client";

import React, { useEffect, useRef, useState } from "react";
import * as THREE from "three";
import { AttackEvent, ThreatTarget } from "@/types/threat";

interface AttackGlobe3DProps {
  events: AttackEvent[];
  target: ThreatTarget;
  onSelectEvent: (event: AttackEvent) => void;
}

interface ProjectedCallout {
  id: string;
  x: number;
  y: number;
  visible: boolean;
  event: AttackEvent;
}

interface ActiveArc {
  id: string;
  event: AttackEvent;
  curve: THREE.QuadraticBezierCurve3;
  line: THREE.Line;
  head: THREE.Mesh;
  ring: THREE.Mesh;
  sourceMarker: THREE.Mesh;
  sourcePos: THREE.Vector3;
  createdAt: number;
  durationMs: number;
}

const GLOBE_RADIUS = 2.05;

function latLonToVector3(lat: number, lon: number, radius: number): THREE.Vector3 {
  const phi = (90 - lat) * (Math.PI / 180);
  const theta = (lon + 180) * (Math.PI / 180);
  const x = -radius * Math.sin(phi) * Math.cos(theta);
  const z = radius * Math.sin(phi) * Math.sin(theta);
  const y = radius * Math.cos(phi);
  return new THREE.Vector3(x, y, z);
}

/**
 * Generates a crisp, high-contrast Enterprise White/Light-themed world map texture
 * completely offline (soft ice-blue oceans, architectural slate landmasses, fine graticule).
 */
function createEnterpriseLightEarthTexture(): THREE.CanvasTexture {
  const width = 2048;
  const height = 1024;
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d")!;

  // Clean light-blue/alabaster ocean gradient
  const grad = ctx.createLinearGradient(0, 0, 0, height);
  grad.addColorStop(0, "#f1f5f9");
  grad.addColorStop(0.5, "#e8f0fe");
  grad.addColorStop(1, "#f1f5f9");
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, width, height);

  // Crisp subtle lat/lon graticule
  ctx.strokeStyle = "rgba(148, 163, 184, 0.28)";
  ctx.lineWidth = 1;
  for (let lon = -180; lon <= 180; lon += 15) {
    const x = ((lon + 180) / 360) * width;
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, height);
    ctx.stroke();
  }
  for (let lat = -75; lat <= 75; lat += 15) {
    const y = ((90 - lat) / 180) * height;
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(width, y);
    ctx.stroke();
  }

  const continents: [number, number][][] = [
    // North America
    [
      [-168, 65], [-145, 70], [-125, 69], [-95, 68], [-80, 62], [-64, 58],
      [-55, 48], [-67, 44], [-75, 35], [-81, 25], [-90, 29], [-97, 26],
      [-96, 18], [-88, 15], [-83, 10], [-78, 8], [-84, 11], [-92, 14],
      [-105, 19], [-112, 27], [-118, 33], [-124, 42], [-130, 54], [-148, 60],
      [-162, 58],
    ],
    // Greenland
    [
      [-52, 60], [-42, 60], [-22, 70], [-18, 81], [-45, 83], [-68, 76], [-56, 66],
    ],
    // South America
    [
      [-79, 9], [-70, 12], [-60, 8], [-50, 1], [-35, -6], [-38, -14],
      [-42, -23], [-53, -34], [-65, -42], [-68, -54], [-74, -52], [-73, -38],
      [-71, -18], [-81, -5],
    ],
    // Europe
    [
      [-9, 37], [-9, 43], [-2, 44], [-4, 48], [2, 51], [8, 54], [10, 58],
      [6, 62], [16, 69], [28, 71], [42, 67], [55, 68], [60, 56], [46, 48],
      [38, 45], [29, 41], [23, 37], [15, 38], [12, 44], [5, 43], [0, 39],
    ],
    // UK & Ireland
    [
      [-6, 50], [1, 51], [1, 55], [-4, 58], [-7, 55],
    ],
    // Africa
    [
      [-17, 15], [-13, 28], [-6, 36], [10, 37], [25, 32], [33, 31], [42, 12],
      [51, 11], [41, -2], [40, -15], [33, -26], [26, -34], [18, -34],
      [14, -22], [12, -6], [8, 4], [-5, 5], [-15, 11],
    ],
    // Madagascar
    [
      [44, -25], [47, -25], [50, -13], [46, -15],
    ],
    // Asia
    [
      [27, 40], [36, 36], [44, 30], [56, 26], [59, 22], [52, 16], [44, 13],
      [50, 29], [61, 25], [68, 24], [73, 19], [77, 8], [81, 15], [88, 22],
      [96, 16], [100, 13], [104, 1], [109, 12], [108, 21], [118, 24],
      [122, 31], [120, 38], [126, 35], [130, 42], [140, 46], [142, 55],
      [162, 60], [178, 66], [160, 70], [135, 72], [105, 76], [80, 73],
      [60, 68], [58, 55], [48, 45], [38, 42],
    ],
    // Japan
    [
      [130, 32], [136, 34], [141, 38], [145, 44], [140, 43], [135, 36],
    ],
    // SE Asia Islands
    [
      [96, 5], [105, -6], [116, -8], [118, -2], [109, 2], [102, 1],
    ],
    // Australia
    [
      [114, -22], [123, -16], [131, -12], [137, -15], [142, -11], [149, -20],
      [153, -28], [150, -37], [140, -38], [132, -32], [115, -34], [113, -26],
    ],
    // New Zealand
    [
      [167, -46], [173, -42], [178, -37], [174, -35], [171, -41],
    ],
  ];

  const drawPoly = (pts: [number, number][]) => {
    ctx.beginPath();
    pts.forEach(([lon, lat], idx) => {
      const x = ((lon + 180) / 360) * width;
      const y = ((90 - lat) / 180) * height;
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.closePath();
  };

  // Architectural slate-white landmasses with crisp borders
  continents.forEach((poly) => {
    drawPoly(poly);
    ctx.fillStyle = "#cbd5e1";
    ctx.fill();
    ctx.strokeStyle = "#64748b";
    ctx.lineWidth = 2;
    ctx.stroke();
  });

  const texture = new THREE.CanvasTexture(canvas);
  texture.needsUpdate = true;
  return texture;
}

export default function AttackGlobe3D({
  events,
  target,
  onSelectEvent,
}: AttackGlobe3DProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [autoRotate, setAutoRotate] = useState(true);
  const autoRotateRef = useRef(true);
  const [callouts, setCallouts] = useState<ProjectedCallout[]>([]);

  const activeArcsRef = useRef<ActiveArc[]>([]);
  const seenEventIdsRef = useRef<Set<string>>(new Set());
  const globeGroupRef = useRef<THREE.Group | null>(null);

  useEffect(() => {
    autoRotateRef.current = autoRotate;
  }, [autoRotate]);

  // Spawn 3D attack arcs strictly from real ingested telemetry
  useEffect(() => {
    const group = globeGroupRef.current;
    if (!group) return;

    if (events.length === 0) {
      // Clear arcs when store is cleared
      activeArcsRef.current.forEach((arc) => {
        group.remove(arc.line, arc.head, arc.sourceMarker, arc.ring);
        arc.line.geometry.dispose();
        arc.head.geometry.dispose();
        arc.sourceMarker.geometry.dispose();
        arc.ring.geometry.dispose();
      });
      activeArcsRef.current = [];
      seenEventIdsRef.current.clear();
      setCallouts([]);
      return;
    }

    const newEvents = events
      .slice(0, 15)
      .filter((ev) => !seenEventIdsRef.current.has(ev.id));

    newEvents.forEach((ev) => {
      seenEventIdsRef.current.add(ev.id);
      if (seenEventIdsRef.current.size > 500) {
        const first = seenEventIdsRef.current.values().next().value;
        if (first) seenEventIdsRef.current.delete(first);
      }

      const startVec = latLonToVector3(ev.source.lat, ev.source.lon, GLOBE_RADIUS + 0.015);
      const endVec = latLonToVector3(ev.target.lat, ev.target.lon, GLOBE_RADIUS + 0.015);

      const mid = startVec.clone().add(endVec).multiplyScalar(0.5);
      const distance = startVec.distanceTo(endVec);
      const altitude = GLOBE_RADIUS + Math.min(1.4, Math.max(0.35, distance * 0.4));
      mid.normalize().multiplyScalar(altitude);

      const curve = new THREE.QuadraticBezierCurve3(startVec, mid, endVec);
      const points = curve.getPoints(48);
      const lineGeo = new THREE.BufferGeometry().setFromPoints(points);
      const color = new THREE.Color(ev.detection.color || "#2563eb");

      const lineMat = new THREE.LineBasicMaterial({
        color,
        transparent: true,
        opacity: 0.9,
      });
      const line = new THREE.Line(lineGeo, lineMat);

      const headGeo = new THREE.SphereGeometry(0.044, 12, 12);
      const headMat = new THREE.MeshBasicMaterial({ color });
      const head = new THREE.Mesh(headGeo, headMat);
      head.position.copy(startVec);

      const srcGeo = new THREE.SphereGeometry(0.038, 12, 12);
      const srcMat = new THREE.MeshBasicMaterial({ color });
      const sourceMarker = new THREE.Mesh(srcGeo, srcMat);
      sourceMarker.position.copy(startVec);

      const ringGeo = new THREE.RingGeometry(0.048, 0.078, 24);
      const ringMat = new THREE.MeshBasicMaterial({
        color,
        side: THREE.DoubleSide,
        transparent: true,
        opacity: 0.85,
      });
      const ring = new THREE.Mesh(ringGeo, ringMat);
      ring.position.copy(startVec.clone().normalize().multiplyScalar(GLOBE_RADIUS + 0.02));
      ring.lookAt(startVec.clone().multiplyScalar(2));

      group.add(line, head, sourceMarker, ring);

      activeArcsRef.current.push({
        id: ev.id,
        event: ev,
        curve,
        line,
        head,
        ring,
        sourceMarker,
        sourcePos: startVec,
        createdAt: performance.now(),
        durationMs: 12000,
      });

      while (activeArcsRef.current.length > 30) {
        const oldest = activeArcsRef.current.shift();
        if (oldest) {
          group.remove(oldest.line, oldest.head, oldest.sourceMarker, oldest.ring);
          oldest.line.geometry.dispose();
          oldest.head.geometry.dispose();
          oldest.sourceMarker.geometry.dispose();
          oldest.ring.geometry.dispose();
        }
      }
    });
  }, [events]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(
      45,
      container.clientWidth / container.clientHeight,
      0.1,
      100
    );
    camera.position.set(0, 0.9, 5.65);

    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    renderer.setSize(container.clientWidth, container.clientHeight);
    container.appendChild(renderer.domElement);

    // Clean studio daylight lighting for white theme
    const ambient = new THREE.AmbientLight(0xffffff, 1.35);
    scene.add(ambient);
    const keyLight = new THREE.DirectionalLight(0xe0f2fe, 0.9);
    keyLight.position.set(5, 4, 6);
    scene.add(keyLight);
    const rimLight = new THREE.DirectionalLight(0x93c5fd, 0.45);
    rimLight.position.set(-5, -2, -4);
    scene.add(rimLight);

    const globeGroup = new THREE.Group();
    globeGroup.rotation.y = -2.1;
    globeGroup.rotation.x = 0.22;
    scene.add(globeGroup);
    globeGroupRef.current = globeGroup;

    // Enterprise Light Earth Sphere
    const earthTexture = createEnterpriseLightEarthTexture();
    const earthGeo = new THREE.SphereGeometry(GLOBE_RADIUS, 64, 64);
    const earthMat = new THREE.MeshPhongMaterial({
      map: earthTexture,
      shininess: 14,
      specular: new THREE.Color(0xcbd5e1),
    });
    globeGroup.add(new THREE.Mesh(earthGeo, earthMat));

    // Soft light-blue outer halo
    const haloGeo = new THREE.SphereGeometry(GLOBE_RADIUS * 1.055, 48, 48);
    const haloMat = new THREE.ShaderMaterial({
      vertexShader: `
        varying vec3 vNormal;
        void main() {
          vNormal = normalize(normalMatrix * normal);
          gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
        }
      `,
      fragmentShader: `
        varying vec3 vNormal;
        void main() {
          float intensity = pow(0.65 - dot(vNormal, vec3(0.0, 0.0, 1.0)), 2.8);
          gl_FragColor = vec4(0.145, 0.388, 0.922, 0.35) * intensity;
        }
      `,
      side: THREE.BackSide,
      transparent: true,
    });
    globeGroup.add(new THREE.Mesh(haloGeo, haloMat));

    // Honeypot Target Beacon (Emerald)
    const targetPos = latLonToVector3(target.lat, target.lon, GLOBE_RADIUS + 0.02);
    const beaconCore = new THREE.Mesh(
      new THREE.SphereGeometry(0.058, 16, 16),
      new THREE.MeshBasicMaterial({ color: 0x059669 })
    );
    beaconCore.position.copy(targetPos);
    globeGroup.add(beaconCore);

    const beaconRing = new THREE.Mesh(
      new THREE.RingGeometry(0.08, 0.12, 32),
      new THREE.MeshBasicMaterial({
        color: 0x059669,
        side: THREE.DoubleSide,
        transparent: true,
        opacity: 0.85,
      })
    );
    beaconRing.position.copy(targetPos.clone().normalize().multiplyScalar(GLOBE_RADIUS + 0.025));
    beaconRing.lookAt(targetPos.clone().multiplyScalar(2));
    globeGroup.add(beaconRing);

    // Drag-to-Rotate & Scroll-to-Zoom
    let isDragging = false;
    let prevX = 0;
    let prevY = 0;

    const onPointerDown = (e: PointerEvent) => {
      isDragging = true;
      prevX = e.clientX;
      prevY = e.clientY;
    };
    const onPointerMove = (e: PointerEvent) => {
      if (!isDragging) return;
      const dx = e.clientX - prevX;
      const dy = e.clientY - prevY;
      globeGroup.rotation.y += dx * 0.0055;
      globeGroup.rotation.x = Math.max(-1.15, Math.min(1.15, globeGroup.rotation.x + dy * 0.0055));
      prevX = e.clientX;
      prevY = e.clientY;
    };
    const onPointerUp = () => {
      isDragging = false;
    };
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      camera.position.z = Math.max(3.6, Math.min(8.5, camera.position.z + e.deltaY * 0.003));
    };

    const domEl = renderer.domElement;
    domEl.addEventListener("pointerdown", onPointerDown);
    window.addEventListener("pointermove", onPointerMove);
    window.addEventListener("pointerup", onPointerUp);
    domEl.addEventListener("wheel", onWheel, { passive: false });

    const onResize = () => {
      if (!container) return;
      camera.aspect = container.clientWidth / container.clientHeight;
      camera.updateProjectionMatrix();
      renderer.setSize(container.clientWidth, container.clientHeight);
    };
    window.addEventListener("resize", onResize);

    let animId = 0;
    let lastCalloutUpdate = 0;

    const animate = (now: number) => {
      animId = requestAnimationFrame(animate);

      if (autoRotateRef.current && !isDragging) {
        globeGroup.rotation.y += 0.0014;
      }

      const pulse = 1 + 0.45 * Math.sin(now * 0.0045);
      beaconRing.scale.set(pulse, pulse, 1);

      const remaining: ActiveArc[] = [];
      for (const arc of activeArcsRef.current) {
        const age = now - arc.createdAt;
        if (age > arc.durationMs) {
          globeGroup.remove(arc.line, arc.head, arc.sourceMarker, arc.ring);
          arc.line.geometry.dispose();
          arc.head.geometry.dispose();
          arc.sourceMarker.geometry.dispose();
          arc.ring.geometry.dispose();
          continue;
        }
        const progress = (age % 2200) / 2200;
        arc.head.position.copy(arc.curve.getPoint(progress));

        const ringScale = 1 + ((age % 1200) / 1200) * 1.35;
        arc.ring.scale.set(ringScale, ringScale, 1);

        const fade = age > arc.durationMs - 1500 ? (arc.durationMs - age) / 1500 : 1;
        (arc.line.material as THREE.LineBasicMaterial).opacity = 0.9 * fade;
        (arc.ring.material as THREE.MeshBasicMaterial).opacity = 0.8 * fade;

        remaining.push(arc);
      }
      activeArcsRef.current = remaining;

      if (now - lastCalloutUpdate > 65) {
        lastCalloutUpdate = now;
        const width = container.clientWidth;
        const height = container.clientHeight;
        const seenRegions = new Set<string>();
        const nextCallouts: ProjectedCallout[] = [];

        for (let i = activeArcsRef.current.length - 1; i >= 0; i--) {
          const arc = activeArcsRef.current[i];
          const regionKey = arc.event.source.region_label;
          if (seenRegions.has(regionKey)) continue;
          seenRegions.add(regionKey);

          const worldPos = arc.sourcePos.clone();
          globeGroup.localToWorld(worldPos);

          const camDir = camera.position.clone().normalize();
          const nodeDir = worldPos.clone().normalize();
          const isFrontFacing = nodeDir.dot(camDir) > 0.12;

          const projected = worldPos.project(camera);
          const x = (projected.x * 0.5 + 0.5) * width;
          const y = (-projected.y * 0.5 + 0.5) * height;

          nextCallouts.push({
            id: arc.id,
            x,
            y,
            visible: isFrontFacing && x > 40 && x < width - 40 && y > 40 && y < height - 40,
            event: arc.event,
          });

          if (nextCallouts.length >= 4) break;
        }
        setCallouts(nextCallouts);
      }

      renderer.render(scene, camera);
    };

    animId = requestAnimationFrame(animate);

    return () => {
      cancelAnimationFrame(animId);
      domEl.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("pointerup", onPointerUp);
      domEl.removeEventListener("wheel", onWheel);
      window.removeEventListener("resize", onResize);
      renderer.dispose();
      if (domEl.parentElement) domEl.parentElement.removeChild(domEl);
    };
  }, [target.lat, target.lon]);

  return (
    <div className="enterprise-card relative w-full h-full min-h-[480px] overflow-hidden rounded-xl bg-gradient-to-b from-white to-slate-50">
      <div ref={containerRef} className="w-full h-full cursor-grab active:cursor-grabbing" />

      {/* Top-Left Target Sensor Pill */}
      <div className="pointer-events-none absolute top-3.5 left-3.5 flex flex-col gap-1.5">
        <div className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-white/95 px-3 py-1.5 text-xs font-medium text-slate-800 shadow-sm backdrop-blur">
          <span className="h-2 w-2 rounded-full bg-emerald-500 animate-pulse" />
          <span>
            Honeypot Target: <strong>{target.city}, {target.country}</strong>
          </span>
        </div>
        <div className="inline-flex items-center gap-2 rounded-lg border border-slate-200/80 bg-white/90 px-3 py-1 text-[11px] font-mono text-slate-600 shadow-sm">
          <span>Sensors: T-Pot • Cowrie • CandyJar</span>
        </div>
      </div>

      {/* Top-Right Globe Controls */}
      <div className="absolute top-3.5 right-3.5 flex items-center gap-2">
        <button
          onClick={() => setAutoRotate((v) => !v)}
          className={`rounded-lg border px-3 py-1.5 text-xs font-medium shadow-sm transition ${
            autoRotate
              ? "border-blue-200 bg-blue-50 text-blue-700 hover:bg-blue-100"
              : "border-slate-200 bg-white text-slate-600 hover:bg-slate-50"
          }`}
        >
          {autoRotate ? "Auto-Orbit: On" : "Auto-Orbit: Off"}
        </button>
      </div>

      {/* Empty State Indicator (when 0 live events ingested yet) */}
      {events.length === 0 && (
        <div className="pointer-events-none absolute inset-x-0 bottom-14 flex justify-center px-4">
          <div className="rounded-lg border border-slate-200 bg-white/95 px-4 py-2 text-xs text-slate-600 shadow-md backdrop-blur">
            <span className="font-semibold text-slate-800">Listening for live sensor telemetry.</span>{" "}
            Attack arcs appear automatically when real traffic hits Cowrie, CandyJar, or T-Pot.
          </div>
        </div>
      )}

      {/* Floating 3D-Projected Live Attack Callouts */}
      {callouts.map(
        (c) =>
          c.visible && (
            <button
              key={c.id}
              onClick={() => onSelectEvent(c.event)}
              style={{
                left: `${c.x}px`,
                top: `${c.y}px`,
                borderLeftColor: c.event.detection.color,
              }}
              className="absolute -translate-x-1/2 -translate-y-[120%] rounded-lg border border-slate-200 border-l-4 bg-white/95 px-3 py-1.5 text-left shadow-lg backdrop-blur transition hover:scale-105"
            >
              <div className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-900">
                <span
                  className="h-2 w-2 rounded-full"
                  style={{ backgroundColor: c.event.detection.color }}
                />
                <span className="truncate max-w-[175px]">
                  {c.event.source.region_label}
                </span>
              </div>
              <div
                className="text-[11px] font-semibold"
                style={{ color: c.event.detection.color }}
              >
                {c.event.detection.action_banner}
              </div>
              <div className="text-[10px] font-mono text-slate-500">
                {c.event.source.ip} • {c.event.telemetry.requests_per_sec} req/s
              </div>
            </button>
          )
      )}

      {/* Bottom Legend Bar */}
      <div className="pointer-events-none absolute bottom-3 left-3 right-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white/95 px-3.5 py-2 text-[11px] font-medium text-slate-600 shadow-sm backdrop-blur">
        <div className="flex flex-wrap items-center gap-3.5">
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-[#2563eb]" /> Curl Flood
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-[#d97706]" /> Siege / DoS
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-[#dc2626]" /> Malware Dropper
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-[#e11d48]" /> Cowrie SSH
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-[#7c3aed]" /> Web Exploit
          </span>
        </div>
        <span className="text-slate-400">Drag to rotate • Scroll to zoom • Click pin to inspect</span>
      </div>
    </div>
  );
}
