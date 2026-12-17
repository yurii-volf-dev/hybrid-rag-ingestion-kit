import { createRagServer } from "./server.js";

const { server, store, config } = createRagServer();

server.listen(config.port, config.host, () => {
  const stats = store.getStats();
  console.log(
    JSON.stringify({
      event: "server_started",
      service: "hybrid-rag-ingestion-kit",
      url: `http://${config.host}:${config.port}`,
      documents: stats.documents,
      chunks: stats.chunks,
    })
  );
});

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => {
    server.close(() => {
      process.exit(0);
    });
  });
}
