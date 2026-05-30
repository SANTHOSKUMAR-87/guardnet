document.addEventListener("DOMContentLoaded", renderGuardNetCharts);
window.addEventListener("guardnet-theme-change", () => {
    Object.values(Chart.instances || {}).forEach((chart) => chart.destroy());
    renderGuardNetCharts();
});

function chartColors() {
    const styles = getComputedStyle(document.documentElement);
    return {
        text: styles.getPropertyValue("--text").trim(),
        muted: styles.getPropertyValue("--muted").trim(),
        primary: styles.getPropertyValue("--primary").trim(),
        success: styles.getPropertyValue("--success").trim(),
        warning: styles.getPropertyValue("--warning").trim(),
        danger: styles.getPropertyValue("--danger").trim()
    };
}

function renderGuardNetCharts() {
    if (typeof Chart === "undefined") return;
    const c = chartColors();
    Chart.defaults.color = c.text;
    Chart.defaults.borderColor = "rgba(148,163,184,.22)";

    document.querySelectorAll("#severityPie").forEach((canvas) => {
        const values = JSON.parse(canvas.dataset.values || "{}");
        new Chart(canvas, {
            type: "doughnut",
            data: {
                labels: Object.keys(values),
                datasets: [{ data: Object.values(values), backgroundColor: [c.danger, "#FB7185", c.warning, c.success], borderWidth: 0 }]
            },
            options: { plugins: { legend: { position: "bottom" } }, cutout: "62%" }
        });
    });

    document.querySelectorAll("#categoryRadar").forEach((canvas) => {
        const values = JSON.parse(canvas.dataset.values || "{}");
        new Chart(canvas, {
            type: "radar",
            data: {
                labels: Object.keys(values),
                datasets: [{
                    label: "Security Category Score",
                    data: Object.values(values),
                    backgroundColor: "rgba(0,212,255,.18)",
                    borderColor: c.primary,
                    pointBackgroundColor: c.primary
                }]
            },
            options: { scales: { r: { suggestedMin: 0, suggestedMax: 100, grid: { color: "rgba(148,163,184,.25)" } } } }
        });
    });

    document.querySelectorAll("#scoreBar").forEach((canvas) => {
        const values = JSON.parse(canvas.dataset.values || "[]").reverse();
        const labels = JSON.parse(canvas.dataset.labels || "[]").reverse().map((url) => url.replace(/^https?:\/\//, "").slice(0, 24));
        new Chart(canvas, {
            type: "bar",
            data: { labels, datasets: [{ label: "Security Score", data: values, backgroundColor: c.primary, borderRadius: 8 }] },
            options: { scales: { y: { min: 0, max: 100 } }, plugins: { legend: { display: false } } }
        });
    });
}
