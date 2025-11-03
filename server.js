
const http = require("http");
const fs = require("fs");
const crypto = require("crypto");
const url = require("url");

const PORT = 3000;
const FILE_NAME = "users.json"; 

let allUsers = {};


if (fs.existsSync(FILE_NAME)) {
  const fileData = fs.readFileSync(FILE_NAME, "utf-8");
  allUsers = JSON.parse(fileData);
  console.log("I loaded users from file!");
} else {
  console.log("No users file yet, starting with empty.");
}


function saveAllUsers() {
  const dataToSave = JSON.stringify(allUsers, null, 2); 

  fs.writeFileSync(FILE_NAME, dataToSave);
  console.log("Saved users to file!");
}


function makePasswordHash(password) {
  const salt = crypto.randomBytes(16).toString("hex"); 

  const hash = crypto
    .pbkdf2Sync(password, salt, 1000, 64, "sha512")
    .toString("hex");
  return { hash: hash, salt: salt };
}

function checkPassword(inputPass, savedHash, savedSalt) {
  const newHash = crypto
    .pbkdf2Sync(inputPass, savedSalt, 1000, 64, "sha512")
    .toString("hex");
  return newHash === savedHash;
}

function makeToken() {
  return Math.random().toString(36).substring(2, 15);
}

const server = http.createServer((req, res) => {
  console.log("New request:", req.method, req.url);

  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");

  if (req.method === "OPTIONS") {
    res.writeHead(200);
    res.end();
    return;
  }

  const parsed = url.parse(req.url, true);
  const path = parsed.pathname;

  let body = "";
  req.on("data", (chunk) => {
    body = body + chunk;
  });

  req.on("end", () => {
    let input = {};
    if (body) {
      try {
        input = JSON.parse(body);
      } catch (e) {
        console.log("Bad JSON:", body);
      }
    }

    if (req.method === "POST" && path === "/signup") {
      const username = input.username;
      const password = input.password;

      if (!username || !password) {
        res.writeHead(400);
        res.end(JSON.stringify({ error: "Need username and password!" }));
        return;
      }

      if (allUsers[username]) {
        res.writeHead(400);
        res.end(JSON.stringify({ error: "User already exists!" }));
        return;
      }

      const passwordInfo = makePasswordHash(password);
      allUsers[username] = {
        hash: passwordInfo.hash,
        salt: passwordInfo.salt,
        token: null,
      };

      saveAllUsers();

      res.writeHead(201);
      res.end(JSON.stringify({ message: "You signed up!" }));
      return;
    }


    if (req.method === "POST" && path === "/login") {
      const username = input.username;
      const password = input.password;

      const user = allUsers[username];

      if (!user) {
        res.writeHead(401);
        res.end(JSON.stringify({ error: "Wrong username or password" }));
        return;
      }

      const isCorrect = checkPassword(password, user.hash, user.salt);
      if (!isCorrect) {
        res.writeHead(401);
        res.end(JSON.stringify({ error: "Wrong username or password" }));
        return;
      }

      const token = makeToken();
      allUsers[username].token = token;
      saveAllUsers();

      res.writeHead(200);
      res.end(JSON.stringify({ token: token }));
      return;
    }

    if (req.method === "GET" && path === "/profile") {
      const authHeader = req.headers.authorization;

      if (!authHeader || !authHeader.startsWith("Bearer ")) {
        res.writeHead(401);
        res.end(
          JSON.stringify({ error: "Send Authorization: Bearer <token>" })
        );
        return;
      }

      const token = authHeader.split(" ")[1];

      let foundUser = null;
      for (const name in allUsers) {
        if (allUsers[name].token === token) {
          foundUser = name;
          break;
        }
      }

      if (!foundUser) {
        res.writeHead(401);
        res.end(JSON.stringify({ error: "Bad token!" }));
        return;
      }

      res.writeHead(200);
      res.end(
        JSON.stringify({
          username: foundUser,
          message: "Welcome to your profile!",
        })
      );
      return;
    }

    res.writeHead(404);
    res.end(JSON.stringify({ error: "Page not found" }));
  });
});

server.listen(PORT, () => {
  console.log(`Server is running at http://localhost:${PORT}`);
  console.log("");
  console.log("TEST COMMANDS:");
  console.log("1. Signup:");
  console.log(
    `   curl -X POST http://localhost:${PORT}/signup -H "Content-Type: application/json" -d '{"username":"mike","password":"12345"}'`
  );
  console.log("");
  console.log("2. Login:");
  console.log(
    `   curl -X POST http://localhost:${PORT}/login -H "Content-Type: application/json" -d '{"username":"mike","password":"12345"}'`
  );
  console.log("");
  console.log("3. Profile:");
  console.log(
    `   curl http://localhost:${PORT}/profile -H "Authorization: Bearer YOUR_TOKEN_HERE"`
  );
});
