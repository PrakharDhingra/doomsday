import cytoscape from "cytoscape";
import { useEffect, useRef } from "react";

// Draws devices and links; the layout is redone only when the topology changes.
// Draws devices and links; the layout is redone only when the topology changes.
export default function NetworkMap({ elements, selected, onSelect }) {
  const box = useRef(null);
  const cy = useRef(null);
  const shape = useRef("");

  useEffect(() => {
    cy.current = cytoscape({
      container: box.current,
      style: [
        {
          selector: "node",
          style: {
            "background-color": "data(hex)",
            label: "data(label)",
            color: "#221d4a",
            "font-size": 11,
            "text-valign": "bottom",
            "text-margin-y": 6,
            width: 36,
            height: 36,
            "border-width": 5,
            "border-color": "#fff",
            "underlay-color": "data(hex)",
            "underlay-opacity": 0.22,
            "underlay-padding": 9,
            "underlay-shape": "ellipse",
          },
        },
        {
          selector: "node[risk >= 0.2]",
          style: {
            "border-color": "#f97316",
            "border-style": "dashed",
            label: (n) => `${n.data("label")}  ${Math.round(n.data("risk") * 100)}% risk`,
          },
        },
        {
          selector: "node[?critical]",
          style: { shape: "diamond", width: 46, height: 46 },
        },
        {
          selector: "node:selected",
          style: { "border-width": 5, "border-color": "#5b45e0" },
        },
        {
          selector: "edge",
          style: { width: 1.5, "line-color": "#c5bff0", "line-style": "dashed" },
        },
        {
          selector: 'edge[kind="traffic"]',
          style: { width: 3, "line-color": "#0ea5a0", "line-style": "solid" },
        },
      ],
    });
    const calm = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let wide = false; // breached devices send out a pulse
    const pulse = calm
      ? null
      : setInterval(() => {
          wide = !wide;
          cy.current
            .nodes('[color = "RED"]')
            .animate({ style: { "underlay-padding": wide ? 22 : 8 } }, { duration: 650 });
        }, 700);
    cy.current.on("tap", "node", (e) => onSelect(e.target.id()));
    return () => {
      clearInterval(pulse);
      cy.current.destroy();
      shape.current = "";
    };
  }, []);

  useEffect(() => {
    const graph = cy.current;
    const next = elements
      .map((e) => e.data.id || `${e.data.source}>${e.data.target}:${e.data.kind}`)
      .join();
    if (next !== shape.current) {
      // lay out again only when devices or links change
      shape.current = next;
      graph.elements().remove();
      graph.add(structuredClone(elements));
      graph.layout({ name: "cose", animate: false, padding: 40 }).run();
      if (graph.zoom() > 1.4) {
        graph.zoom(1.4);
        graph.center();
      }
    } else {
      elements.forEach((e) => e.data.id && graph.$id(e.data.id).data(e.data));
    }
    graph.nodes().unselect();
    if (selected) graph.$id(selected).select();
  }, [elements, selected]);

  return (
    <div className="stage">
      <div className="orbits" aria-hidden="true">
        <i />
        <i />
        <i />
      </div>
      <div
        className="map"
        ref={box}
        role="img"
        aria-label="Network map. Use the device list to select by keyboard."
      />
      <p className="legend">
        <span className="ok">● Stable</span>
        <span className="warn">● Check</span>
        <span className="red">● Breached</span>
        <span className="isolated">● Isolated</span>
        <span>◌ Dashed ring: at risk next</span>
        <span>◆ Most central</span>
      </p>
    </div>
  );
}
