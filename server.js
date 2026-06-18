require("dotenv").config();
const jwt = require("jsonwebtoken");
const sanitizeHtml = require("sanitize-html");
const bcrypt = require("bcrypt");
const cookieParse = require("cookie-parser");
const express = require("express");
const db = require("better-sqlite3")("ourApp.db");
db.pragma("journal_mode = WAL");

// DATABASE SETUP
const createTables = db.transaction(() => {
  db.prepare(
    `       
            CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username STRING NOT NULL UNIQUE,
            password STRING NOT NULL)
         `,
  ).run();

  db.prepare(
    `
    CREATE TABLE IF NOT EXISTS posts(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    createdDate TEXT,
    title STRING NOT NULL,
    body TEXT NOT NULL,
    authorid INTEGER,
    FOREIGN KEY (authorid) REFERENCES users (id)
    )
    `,
  ).run();
});

createTables();

//end db
const app = express();

app.set("view engine", "ejs");
app.use(express.static("public"));
app.use(express.urlencoded({ extended: false }));
app.use(cookieParse());

app.use(function (req, res, next) {
  res.locals.errors = [];

  // try to decode incoming cookie
  try {
    const decoded = jwt.verify(req.cookies.ourSimpleApp, process.env.JWTSECRET);
    req.user = decoded;
  } catch (err) {
    req.user = false;
  }

  res.locals.user = req.user;
  console.log(req.user);
  next();
});

app.get("/", (req, res) => {
  if (req.user) {
    const postsStatement = db.prepare("SELECT * FROM posts WHERE authorid = ?");
    const posts = postsStatement.all(req.user.userid);
    return res.render("dashboard", { posts });
  }
  res.render("Homepage");
});

app.get("/login", (req, res) => {
  res.render("Login");
});

app.get("/logout", (req, res) => {
  res.clearCookie("ourSimpleApp");
  res.redirect("/");
});

app.post("/login", (req, res) => {
  let errors = [];

  if (typeof req.body.username !== "string") {
    req.body.username = "";
  }
  if (typeof req.body.password !== "string") {
    req.body.password = "";
  }

  if (req.body.username.trim() === "" || req.body.password === "") {
    errors = ["invalid username / password"];
  }

  if (errors.length > 0) {
    return res.render("Login", { errors });
  }

  const userinquestionstatement = db.prepare(
    "SELECT * FROM users WHERE username = ?",
  );
  const userinquestion = userinquestionstatement.get(req.body.username);

  if (!userinquestion) {
    errors = ["invalid username / password"];
    return res.render("Login", { errors });
  }

  const matchornot = bcrypt.compareSync(
    req.body.password,
    userinquestion.password,
  );
  if (!matchornot) {
    errors = ["invalid username / password"];
    return res.render("Login", { errors });
  }

  const ourTokenValue = jwt.sign(
    {
      exp: Math.floor(Date.now() / 1000) + 60 * 60 * 24,
      skyColor: "blue",
      userid: userinquestion.id,
      username: userinquestion.username,
    },
    process.env.JWTSECRET,
  );
  res.cookie("ourSimpleApp", ourTokenValue, {
    httpOnly: true,
    secure: true,
    sameSite: "strict",
    maxAge: 1000 * 60 * 60 * 24 * 365,
  });

  res.redirect("/");
});

function mustbeloggedin(req, res, next) {
  if (req.user) {
    return next();
  }
  return res.redirect("/");
}

app.get("/create-post", mustbeloggedin, (req, res) => {
  res.render("create-post");
});

function sharedpostvalidation(req) {
  const errors = [];

  if (typeof req.body.title !== "string") req.body.title = "";
  if (typeof req.body.body !== "string") req.body.body = "";

  //trim - sanitize or strip out html
  req.body.title = sanitizeHtml(req.body.title.trim(), {
    allowedTags: [],
    allowedAttributes: {},
  });
  req.body.body = sanitizeHtml(req.body.body.trim(), {
    allowedTags: [],
    allowedAttributes: {},
  });

  if (!req.body.title) {
    errors.push("Please enter a title");
  }
  if (!req.body.body) {
    errors.push("Please enter a content");
  }

  return errors;
}

app.get("/edit-post/:id", mustbeloggedin, (req, res) => {
  //try to look up the post request
  const statement = db.prepare("SELECT * FROM posts WHERE id = ?");
  const post = statement.get(req.params.id);

  if (!post) {
    return res.redirect("/");
  }
  //if youre not te autor, redirect to home page
  if (post.authorid !== req.user.userid) {
    return res.redirect("/");
  }

  //otherwise render the edit post template
  res.render("edit-post", { post });
});

app.post("/edit-post/:id", mustbeloggedin, (req, res) => {
  //try to look up the post request
  const statement = db.prepare("SELECT * FROM posts WHERE id = ?");
  const post = statement.get(req.params.id);

  if (!post) {
    return res.redirect("/");
  }
  //if youre not te autor, redirect to home page
  if (post.authorid !== req.user.userid) {
    return res.redirect("/");
  }

  const errors = sharedpostvalidation(req);

  if (errors.length) {
    return res.render("edit-post", { errors, post });
  }

  const updatestatement = db.prepare(
    "UPDATE posts SET title = ?, body = ? WHERE id = ?",
  );
  updatestatement.run(req.body.title, req.body.body, req.params.id);

  res.redirect(`/post/${req.params.id}`);
});

app.post("/delete-post/:id", mustbeloggedin, (req, res) => {
  //try to look up the post request
  const statement = db.prepare("SELECT * FROM posts WHERE id = ?");
  const post = statement.get(req.params.id);

  if (!post) {
    return res.redirect("/");
  }
  //if youre not te autor, redirect to home page
  if (post.authorid !== req.user.userid) {
    return res.redirect("/");
  }

  const deletestatement = db.prepare("DELETE FROM posts WHERE id = ?");
  deletestatement.run(req.params.id);

  res.redirect("/");
});

app.get("/post/:id", (req, res) => {
  const statement = db.prepare(
    "SELECT posts.*, users.username FROM posts INNER JOIN users ON posts.authorid = users.id WHERE posts.id = ?",
  );
  const post = statement.get(req.params.id);

  if (!post) {
    return res.redirect("/");
  }
  const isAuthor = post.authorid !== req.user.userid;

  res.render("single-post", { post, isAuthor });
});

app.post("/create-post", mustbeloggedin, (req, res) => {
  const errors = sharedpostvalidation(req);

  if (errors.length) {
    return res.render("create-post", { errors });
  }

  //save into database
  const ourStatement = db.prepare(
    "INSERT INTO posts (title, body, authorid, createdDate) VALUES (?, ?, ?, ?)",
  );
  const result = ourStatement.run(
    req.body.title,
    req.body.body,
    req.user.userid,
    new Date().toISOString(),
  );

  const getPostStatement = db.prepare("SELECT * FROM posts WHERE ROWID = ?");
  const realPost = getPostStatement.get(result.lastInsertRowid);

  res.redirect(`/post/${realPost.id}`);
});

app.post("/register", (req, res) => {
  const errors = [];

  if (typeof req.body.username !== "string") {
    req.body.username = "";
  }
  if (typeof req.body.password !== "string") {
    req.body.password = "";
  }

  req.body.username = req.body.username.trim();
  if (!req.body.username) errors.push("you must provide a username");

  if (req.body.username && req.body.username.length < 3)
    errors.push("username must be at least 3 characters long");
  if (req.body.username && req.body.username.length > 10)
    errors.push("username must be at most 10 characters long");
  if (req.body.username && !req.body.username.match(/^[a-zA-Z0-9]+$/))
    errors.push("username can only contain letters and numbers");
  //chec if user name exist already
  const usernamestatement = db.prepare(
    "SELECT * FROM users WHERE username = ?",
  );
  const usernamecheck = usernamestatement.get(req.body.username);

  if (usernamecheck) errors.push("username already taken");

  if (!req.body.username) errors.push("you must provide a username");

  if (req.body.password && req.body.password.length < 12)
    errors.push("password must be at least 12 characters long");
  if (req.body.password && req.body.password.length > 70)
    errors.push("password must be at most 70 characters long");

  if (errors.length) {
    return res.render("Homepage", { errors });
  }
  // save the new user into a database
  const salt = bcrypt.genSaltSync(10);
  req.body.password = bcrypt.hashSync(req.body.password, salt);

  const ourStatement = db.prepare(
    "INSERT INTO users (username, password) VALUES (?, ?)",
  );
  const result = ourStatement.run(req.body.username, req.body.password);
  const lookupstatement = db.prepare("SELECT * FROM users WHERE ROWID = ?");
  const ourUser = lookupstatement.get(result.lastInsertRowid);
  //log the user in by giving them a cookie

  const ourTokenValue = jwt.sign(
    {
      exp: Math.floor(Date.now() / 1000) + 60 * 60 * 24,
      skyColor: "blue",
      userid: ourUser.id,
      username: ourUser.username,
    },
    process.env.JWTSECRET,
  );
  res.cookie("ourSimpleApp", ourTokenValue, {
    httpOnly: true,
    secure: true,
    sameSite: "strict",
    maxAge: 1000 * 60 * 60 * 24 * 365,
  });

  res.redirect("/");
});

app.listen(3000);
