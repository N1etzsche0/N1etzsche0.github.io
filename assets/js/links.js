
(() => {
  const inks = ["#166534", "#9d174d", "#6d28d9", "#1c4587", "#0f766e", "#9a3412", "#1e3a8a", "#334155"];
  const rots = [-6, -4, -3, -2, 2, 3, 4, 6];

  const hash = (value) => {
    let h = 2166136261;
    for (let i = 0; i < value.length; i++) {
      h ^= value.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return h >>> 0;
  };

  const styleSpot = (spot) => {
    const name = spot.dataset.name || "";
    const h = hash(name);
    const len = Array.from(name).length;
    let size = 1.9;
    if (len > 14) size = 1.42;
    else if (len > 10) size = 1.58;
    else if (len > 7) size = 1.72;
    const ink = spot.classList.contains("is-offline") ? "#64748b" : inks[h % inks.length];
    spot.style.setProperty("--ink", ink);
    spot.style.setProperty("--r", rots[h % rots.length] + "deg");
    spot.style.setProperty("--y", ((h >> 4) % 7 - 3) + "px");
    spot.style.setProperty("--fs", size + "rem");
  };

  document.querySelectorAll("[data-links-grid]").forEach((grid) => {
    const cards = Array.from(grid.querySelectorAll("[data-links-card]"));
    // Shuffle each group once per page load; resizing keeps the same order.
    for (let i = cards.length - 1; i > 0; i -= 1) {
      const j = Math.floor(Math.random() * (i + 1));
      [cards[i], cards[j]] = [cards[j], cards[i]];
    }
    grid.append(...cards);
    cards.forEach(styleSpot);
  });

  // Position the note only when it is shown, after fonts and grid tracks settle.
  document.querySelectorAll('[data-links-card]').forEach(spot => {
    const link = spot.querySelector('a');
    const show = () => {
      const rect = spot.getBoundingClientRect();
      const center = rect.left + rect.width / 2;
      spot.classList.toggle('is-note-left', center < 158);
      spot.classList.toggle('is-note-right', innerWidth - center < 158);
      spot.classList.toggle('is-note-below', rect.top < 190);
      spot.classList.add('is-hot');
    };
    const hide = () => spot.classList.remove('is-hot');
    spot.addEventListener('pointerenter', show);
    spot.addEventListener('pointerleave', hide);
    link.addEventListener('focus', () => { if (link.matches(':focus-visible')) show(); });
    link.addEventListener('blur', hide);
    link.addEventListener('click', hide);
    link.addEventListener('keydown', event => { if (event.key === 'Escape') hide(); });
  });
})();
