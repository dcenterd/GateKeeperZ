/* Hover guide for every Chart.js chart on the site. Over a line or bar chart, the tooltip shows the exact
   values at the mouse position (no need to hit a point), and a vertical line marks that position.
   Load right after Chart.js and before any chart is made. Charts that set their own `interaction` keep it. */
(function () {
  if (!window.Chart) return;
  for (const t of ["line", "bar"]) Chart.overrides[t].interaction = { mode: "index", intersect: false };

  // One look for every chart: quiet grid, small round legend marks, the page's own font and a readable tooltip.
  const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim(), D = Chart.defaults;
  D.font.family = 'Inter, "Segoe UI", system-ui, -apple-system, Roboto, sans-serif';
  D.font.size = 12;
  D.scale.border.display = false;
  D.scales.category.grid = { display: false };
  Object.assign(D.plugins.legend.labels, { usePointStyle: true, pointStyle: "rectRounded", boxWidth: 9, boxHeight: 9, padding: 14 });
  // colours are read when a tooltip is drawn: this script runs before the stylesheet has loaded
  const role = n => () => css(n);
  Object.assign(D.plugins.tooltip, { backgroundColor: role("--card"), titleColor: role("--text"), bodyColor: role("--text"), footerColor: role("--muted"),
    borderColor: role("--border"), borderWidth: 1, padding: 10, cornerRadius: 6, usePointStyle: true, boxPadding: 4 });

  // Text on top of lines: an outline in the card colour keeps it readable.
  window.haloText = (ctx, text, x, y) => {
    ctx.save(); ctx.lineJoin = "round"; ctx.lineWidth = 4; ctx.strokeStyle = css("--card"); ctx.strokeText(text, x, y); ctx.restore();
    ctx.fillText(text, x, y);
  };

  // Values above the points of a chart: the biggest first, and any that would overlap one already drawn is left out (hover shows it).
  window.pointLabels = (ctx, items) => {
    const used = [];
    items.sort((a, b) => b.v - a.v).forEach(p => {
      const w = ctx.measureText(p.text).width / 2 + 3, box = [p.x - w, p.y - 12, p.x + w, p.y + 3];
      if (used.some(u => box[0] < u[2] && box[2] > u[0] && box[1] < u[3] && box[3] > u[1])) return;
      used.push(box); ctx.fillStyle = p.color; haloText(ctx, p.text, p.x, p.y);
    });
  };

  Chart.register({
    id: "hoverLine",
    afterDatasetsDraw(chart) {
      const act = chart.tooltip && chart.tooltip.getActiveElements();
      const area = chart.chartArea;
      if (!act || !act.length || !area || !chart.scales.x || !chart.scales.y) return;
      const horizontal = chart.options.indexAxis === "y";
      const pos = horizontal ? act[0].element.y : act[0].element.x;
      if (!isFinite(pos)) return;
      const css = getComputedStyle(document.documentElement);
      const ctx = chart.ctx;
      ctx.save();
      ctx.beginPath();
      ctx.setLineDash([4, 3]);
      ctx.lineWidth = 1;
      ctx.strokeStyle = (css.getPropertyValue("--muted") || "").trim() || "rgba(128,128,128,.8)";
      if (horizontal) { ctx.moveTo(area.left, pos); ctx.lineTo(area.right, pos); }
      else { ctx.moveTo(pos, area.top); ctx.lineTo(pos, area.bottom); }
      ctx.stroke();
      ctx.restore();
    },
  });
})();
