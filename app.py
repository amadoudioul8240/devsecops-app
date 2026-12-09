from flask import Flask, jsonify, render_template_string

app = Flask(__name__)

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>DevSecOps App</title>
  <style>
    body {
      font-family: system-ui, -apple-system, sans-serif;
      background: #0f172a;
      color: #f8fafc;
      margin: 0;
      padding: 2rem;
    }
    .card {
      max-width: 640px;
      margin: 2rem auto;
      background: #1e293b;
      border-radius: 12px;
      padding: 2rem;
      box-shadow: 0 12px 30px rgba(0, 0, 0, 0.35);
    }
    .badge {
      display: inline-block;
      background: #16a34a;
      color: #ffffff;
      padding: 0.25rem 0.75rem;
      border-radius: 999px;
      font-size: 0.85rem;
      font-weight: 600;
    }
    .endpoints {
      margin-top: 1.5rem;
      display: flex;
      gap: 1rem;
      flex-wrap: wrap;
    }
    a.btn {
      text-decoration: none;
      background: #0284c7;
      color: #ffffff;
      padding: 0.55rem 1rem;
      border-radius: 8px;
      font-weight: 500;
    }
    a.btn:hover {
      background: #0369a1;
    }
    pre {
      background: #0f172a;
      padding: 1rem;
      border-radius: 8px;
      overflow-x: auto;
      color: #38bdf8;
    }
  </style>
</head>
<body>
  <div class="card">
    <span class="badge" id="status-badge">Vérification...</span>
    <h1>Pipeline DevSecOps</h1>
    <p>Application déployée sur <strong>k3s</strong> via Jenkins, SonarQube, Docker et Trivy.</p>
    <div class="endpoints">
      <a class="btn" href="/">JSON Accueil (/)</a>
      <a class="btn" href="/health">Santé (/health)</a>
    </div>
    <h3>Réponse /health :</h3>
    <pre id="health-output">Chargement...</pre>
  </div>

  <script>
    fetch("/health")
      .then((res) => res.json())
      .then((data) => {
        document.getElementById("health-output").textContent = JSON.stringify(data, null, 2);
        const badge = document.getElementById("status-badge");
        badge.textContent = data.healthy ? "ACTIF & SAIN" : "INDISPONIBLE";
      })
      .catch(() => {
        document.getElementById("health-output").textContent = "Erreur de lecture de /health";
      });
  </script>
</body>
</html>
"""

@app.route("/")
def home():
    return jsonify({"status": "ok", "message": "Pipeline DevSecOps actif"})

@app.route("/health")
def health():
    return jsonify({"healthy": True}), 200

@app.route("/ui")
def ui():
    return render_template_string(HTML_TEMPLATE)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
