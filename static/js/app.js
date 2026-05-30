document.addEventListener("DOMContentLoaded", () => {
    const root = document.documentElement;
    const savedTheme = localStorage.getItem("guardnet-theme") || "dark";
    root.setAttribute("data-theme", savedTheme);

    const themeToggle = document.getElementById("themeToggle");
    if (themeToggle) {
        themeToggle.innerHTML = savedTheme === "dark" ? '<i class="fa-solid fa-moon"></i>' : '<i class="fa-solid fa-sun"></i>';
        themeToggle.addEventListener("click", () => {
            const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
            root.setAttribute("data-theme", next);
            localStorage.setItem("guardnet-theme", next);
            themeToggle.innerHTML = next === "dark" ? '<i class="fa-solid fa-moon"></i>' : '<i class="fa-solid fa-sun"></i>';
            window.dispatchEvent(new Event("guardnet-theme-change"));
        });
    }

    const scanForm = document.getElementById("scanForm");
    if (scanForm) {
        document.querySelectorAll(".scanner-presets button").forEach((button) => {
            button.addEventListener("click", () => {
                document.getElementById("target_url").value = button.dataset.url;
                const attackTarget = document.getElementById("attack_target_url");
                if (attackTarget) attackTarget.value = button.dataset.url;
            });
        });
        scanForm.addEventListener("submit", () => {
            const progressBox = document.getElementById("scanProgress");
            const bar = progressBox.querySelector(".progress-bar");
            const label = document.getElementById("progressLabel");
            const percent = document.getElementById("progressPercent");
            const checks = [...document.querySelectorAll("#liveChecks > div")];
            const names = ["SQL Injection", "XSS", "CSRF", "Headers", "SSL/TLS", "Clickjacking", "Traversal", "Sensitive Info", "Robots.txt", "Admin Pages"];
            progressBox.classList.remove("d-none");
            let step = 0;
            const timer = setInterval(() => {
                step += 1;
                const value = Math.min(96, step * 10);
                bar.style.width = `${value}%`;
                percent.textContent = `${value}%`;
                label.textContent = `Running ${names[Math.min(step - 1, names.length - 1)]} checks...`;
                checks.forEach((row, index) => {
                    row.classList.toggle("done", index < step - 1);
                    row.classList.toggle("active", index === step - 1);
                    const icon = row.querySelector("i");
                    const status = row.querySelector("b");
                    if (index < step - 1) {
                        icon.className = "fa-solid fa-circle-check";
                        status.textContent = "Complete";
                    } else if (index === step - 1) {
                        icon.className = "fa-solid fa-spinner fa-spin";
                        status.textContent = "Scanning";
                    }
                });
                if (step >= 10) clearInterval(timer);
            }, 260);
        });
    }

    const attackForm = document.getElementById("attackForm");
    if (attackForm) {
        attackForm.addEventListener("submit", async (event) => {
            event.preventDefault();
            const targetUrl = document.getElementById("attack_target_url").value.trim();
            const attackType = document.getElementById("attack_type").value;
            const resultBox = document.getElementById("attackResult");
            resultBox.classList.remove("d-none", "is-vulnerable", "is-protected", "is-review");
            setAttackResult({
                label: "Running focused simulation",
                target_url: targetUrl,
                status: "Running",
                severity: "-",
                method: "Safe focused test",
                payload: "Preparing payload simulation...",
                detail: "GuardNet is checking the selected attack surface.",
                recommendation: "Waiting for simulation result.",
                scanned_at: new Date().toLocaleString()
            });

            try {
                const response = await fetch("/api/simulate-attack", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ target_url: targetUrl, attack_type: attackType })
                });
                const data = await response.json();
                if (!response.ok) throw new Error(data.error || "Simulation failed.");
                setAttackResult(data);
                const state = data.status === "Protected" ? "is-protected" : data.status === "Review" ? "is-review" : "is-vulnerable";
                resultBox.classList.add(state);
            } catch (error) {
                setAttackResult({
                    label: "Simulation error",
                    target_url: targetUrl,
                    status: "Error",
                    severity: "Medium",
                    method: "Focused simulation",
                    payload: "-",
                    detail: error.message,
                    recommendation: "Check the URL and selected attack type, then try again.",
                    scanned_at: new Date().toLocaleString()
                });
                resultBox.classList.add("is-vulnerable");
            }
        });
    }

    const chatForm = document.getElementById("chatForm");
    if (chatForm) {
        document.querySelectorAll(".prompt-chips button").forEach((button) => {
            button.addEventListener("click", () => {
                document.getElementById("chatInput").value = button.textContent.trim();
                chatForm.requestSubmit();
            });
        });
        chatForm.addEventListener("submit", async (event) => {
            event.preventDefault();
            const input = document.getElementById("chatInput");
            const message = input.value.trim();
            if (!message) return;
            appendChat("user", message);
            input.value = "";
            appendChat("bot", "Thinking...");
            const response = await fetch("/api/chat", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ message })
            });
            const data = await response.json();
            const bots = document.querySelectorAll(".chat-log .bot");
            bots[bots.length - 1].textContent = data.answer;
        });
    }
});

function setAttackResult(data) {
    document.getElementById("attackTitle").textContent = data.label || "Focused simulation";
    document.getElementById("attackMeta").textContent = `${data.target_url || ""} · ${data.scanned_at || ""}`;
    document.getElementById("attackStatus").textContent = data.status || "-";
    document.getElementById("attackSeverity").textContent = data.severity || "-";
    document.getElementById("attackMethod").textContent = data.method || "-";
    document.getElementById("attackPayload").textContent = data.payload || "-";
    document.getElementById("attackFinding").textContent = data.detail || "-";
    document.getElementById("attackFix").textContent = data.recommendation || "-";
    const icon = document.getElementById("attackStatusIcon");
    if ((data.status || "").toLowerCase() === "protected") {
        icon.innerHTML = '<i class="fa-solid fa-circle-check"></i>';
    } else if ((data.status || "").toLowerCase() === "running") {
        icon.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>';
    } else if ((data.status || "").toLowerCase() === "review") {
        icon.innerHTML = '<i class="fa-solid fa-eye"></i>';
    } else {
        icon.innerHTML = '<i class="fa-solid fa-triangle-exclamation"></i>';
    }
}

function appendChat(type, text) {
    const log = document.getElementById("chatLog");
    const row = document.createElement("div");
    row.className = type;
    row.textContent = text;
    log.appendChild(row);
    log.scrollTop = log.scrollHeight;
}
