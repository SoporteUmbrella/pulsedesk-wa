(function () {
  if (window.__pulsedeskWaBridgeLoaded) return;
  window.__pulsedeskWaBridgeLoaded = true;

  let lastTimestamp = 0;

  // Función auxiliar para enviar un mensaje real a un número de WhatsApp
  window.sendWhatsAppTestMessage = async function (to, text) {
    const res = await fetch("/api/wa-bridge", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ to, text })
    });
    return res.json();
  };

  function handleIncoming(items) {
    if (!Array.isArray(items) || items.length === 0) return;

    items.forEach((item) => {
      if (Number(item.receivedAt || 0) > lastTimestamp) {
        lastTimestamp = Number(item.receivedAt || 0);
      }

      // Dispara un evento personalizado por si tu código actual quiere escucharlo sin acoplarse
      window.dispatchEvent(
        new CustomEvent("pulsedesk:whatsapp-incoming", { detail: item })
      );

      // Si existe state.cards en tu app, agrega o actualiza la conversación de forma segura
      if (typeof window.state !== "undefined" && Array.isArray(window.state.cards)) {
        const phone = String(item.from || "").replace(/\D/g, "");
        const timeStr = new Date(item.receivedAt || Date.now()).toLocaleTimeString([], {
          hour: "2-digit",
          minute: "2-digit"
        });

        let card = window.state.cards.find(
          (c) => String(c.phone || "").replace(/\D/g, "") === phone && phone
        );

        if (!card) {
          card = {
            id: `WA-${phone || Date.now()}`,
            title: `WhatsApp · ${item.senderName || phone}`,
            client: item.senderName || phone,
            phone,
            channel: "WhatsApp",
            status: "Pendiente",
            priority: "Media",
            createdAt: timeStr,
            messages: []
          };
          window.state.cards.unshift(card);
        }

        if (!Array.isArray(card.messages)) card.messages = [];
        const exists = card.messages.some((m) => m.id === item.id);
        if (!exists) {
          card.messages.push({
            id: item.id,
            sender: item.senderName || phone,
            text: item.text || "",
            direction: "incoming",
            timestamp: timeStr
          });
          card.lastMessage = item.text || "";
        }
      }
    });

    if (typeof window.saveCardsToStorage === "function") {
      try {
        window.saveCardsToStorage();
      } catch (_) {}
    }

    const active = document.activeElement;
    const isTyping =
      active && active.closest && active.closest("input, textarea, [contenteditable='true']");
    if (!isTyping && typeof window.renderAll === "function") {
      try {
        window.renderAll();
      } catch (_) {}
    }
  }

  async function checkIncoming() {
    try {
      const res = await fetch(`/api/wa-bridge?since=${encodeURIComponent(lastTimestamp)}`, {
        cache: "no-store"
      });
      if (!res.ok) return;
      const data = await res.json();
      if (data && data.ok && Array.isArray(data.messages)) {
        handleIncoming(data.messages);
      }
    } catch (_) {}
  }

  setInterval(checkIncoming, 4000);
  setTimeout(checkIncoming, 1000);
})();
