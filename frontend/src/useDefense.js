import { useEffect, useRef, useState } from "react";

/** Live server state over WebSocket, with reconnect and per-device score history. */
// Keeps a live WebSocket to the server and reconnects if it drops.
export function useDefense(token, onRejected) {
  const [state, setState] = useState(null);
  const [online, setOnline] = useState(false);
  const socket = useRef(null);

  useEffect(() => {
    if (!token) return;
    let stopped = false,
      timer;
    const connect = () => {
      const scheme = location.protocol === "https:" ? "wss" : "ws";
      const ws = new WebSocket(`${scheme}://${location.host}/ws/dashboard`);
      socket.current = ws;
      ws.onopen = () => ws.send(JSON.stringify({ token }));
      ws.onmessage = (event) => {
        const next = JSON.parse(event.data);
        setState(next);
        setOnline(true);
      };
      ws.onclose = (event) => {
        setOnline(false);
        if (stopped) return;
        if (event.code === 1008) onRejected();
        else timer = setTimeout(connect, 2000);
      };
    };
    connect();
    return () => {
      stopped = true;
      clearTimeout(timer);
      socket.current.close();
    };
  }, [token]);

  const send = (action, ip) => {
    if (socket.current?.readyState === WebSocket.OPEN)
      socket.current.send(JSON.stringify({ action, ip }));
  };
  return { state, online, send };
}
