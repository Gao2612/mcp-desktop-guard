import http from "node:http";

const corsConfig = {
  origin: "*",
  credentials: true
};

const server = http.createServer((_req, res) => {
  res.end(JSON.stringify(corsConfig));
});

server.listen(3000, "0.0.0.0");
