import fs from "fs";
import path from "path";

export default function handler(req, res) {
  const possiblePaths = [
    path.join(process.cwd(), "index.html"),
    path.join(process.cwd(), "public", "index.html")
  ];

  for (const filePath of possiblePaths) {
    if (fs.existsSync(filePath)) {
      const html = fs.readFileSync(filePath, "utf8");
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      return res.status(200).send(html);
    }
  }

  res.setHeader("Content-Type", "text/html; charset=utf-8");
  return res.status(200).send(`
    <!doctype html>
    <html lang="es">
    <head>
      <meta charset="utf-8" />
      <title>PulseDesk WA</title>
    </head>
    <body style="font-family: sans-serif; background: #111; color: #fff; padding: 32px;">
      <h2>PulseDesk WA conectado</h2>
      <p>La ruta <code>/api/app</code> responde correctamente, pero no se encontró <code>index.html</code> en la raíz durante la ejecución.</p>
      <button onclick="fetch('/api/wa-bridge').then(r=>r.json()).then(d=>alert(JSON.stringify(d)))">
        Probar /api/wa-bridge
      </button>
    </body>
    </html>
  `);
}
