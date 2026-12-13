/* Hover guide for every Chart.js chart on the site. Over a line or bar chart, the tooltip shows the exact
   values at the mouse position (no need to hit a point), and a vertical line marks that position.
   Load right after Chart.js and before any chart is made. Charts that set their own `interaction` keep it. */
(function () {
  if (!window.Chart) return;
  for (const t of ["line", "bar"]) Chart.overrides[t].interaction = { mode: "index", intersect: false };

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
