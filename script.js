const form = document.getElementById("scan-form");
const input = document.getElementById("url-input");
const errorBox = document.getElementById("error");
const resultBox = document.getElementById("result");

form.addEventListener("submit", async (event) => {
  event.preventDefault(); // do not reload the page
  errorBox.hidden = true;
  resultBox.hidden = true;
  try {
    // Send the URL to Flask
    const response = await fetch("/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: input.value })
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error);
    showResult(data);
  } catch (error) {
    errorBox.textContent = error.message;
    errorBox.hidden = false;
  }
});

function showResult(data) {
  const colors = { "Safe": "#22c55e", "Suspicious": "#facc15", "High Risk": "#ef4444" };
  const color = colors[data.status];
  document.getElementById("score").textContent = data.score;
  document.getElementById("gauge").style.background =
    `conic-gradient(${color} ${data.score * 3.6}deg, #1e2a4a 0deg)`;

  const badge = document.getElementById("status");
  badge.textContent = data.status === "Safe" ? "Safe (low risk)" : data.status;
  badge.className = "badge " + data.status.toLowerCase().replace(" ", "-");

  // textContent (not innerHTML) prevents XSS
  const reasons = data.reasons.length
    ? data.reasons.map(r => `+${r.points}  ${r.text}`)
    : ["No warning signs found by these rules. This does not guarantee safety."];
  document.getElementById("reasons").replaceChildren(...reasons.map(text => {
    const li = document.createElement("li");
    li.textContent = text;
    return li;
  }));

  document.getElementById("analysis").replaceChildren(...Object.entries(data.analysis).map(([key, value]) => {
    const row = document.createElement("tr");
    for (const text of [key, value]) {
      const cell = document.createElement("td");
      cell.textContent = text;
      cell.className = "url";
      row.appendChild(cell);
    }
    return row;
  }));
  resultBox.hidden = false;
}
