const express = require("express");
const mongoose = require("mongoose");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const bcrypt = require("bcrypt");

const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

app.set("view engine", "ejs");


// ================= DATABASE =================
mongoose.connect("mongodb://127.0.0.1:27017/jwttest")
.then(() => console.log("MongoDB Connected"))
.catch(err => console.log(err));


// ================= USER MODEL =================
const userSchema = new mongoose.Schema({
    name: String,
    email: String,
    password: String
});

const userModel = mongoose.model("User", userSchema);


// ================= REGISTER =================
app.get("/register", async function(req, res) {

    let { name, email, password } = req.body;

    let hash = await bcrypt.hash(password, 10);

    let user = await userModel.create({
        name,
        email,
        password: hash
    });

    let token = jwt.sign({ email: email }, "secretkey");

    res.cookie("token", token);

    res.send("User Registered Successfully");
});


// ================= LOGIN =================
app.get("/login", async function(req, res) {

    let { email, password } = req.body;

    let user = await userModel.findOne({ email });

    if (!user) return res.send("No user found");

    let result = await bcrypt.compare(password, user.password);

    if (!result) return res.send("Wrong password");

    let token = jwt.sign({ email: email }, "secretkey");

    res.cookie("token", token);

    res.send("Login Successful");
});


// ================= MIDDLEWARE =================
function isLoggedIn(req, res, next) {

    if (!req.cookies.token) {
        return res.send("You must login first");
    }

    try {
        let data = jwt.verify(req.cookies.token, "secretkey");
        req.user = data;
        next();
    } catch (err) {
        return res.send("Invalid Token");
    }
}


// ================= PROFILE ROUTE =================
app.get("/profile", isLoggedIn, async function(req, res) {

    let user = await userModel.findOne({ email: req.user.email });

    if (!user) return res.send("User not found");

    res.send(`Welcome ${user.name}`);
});


// ================= SERVER =================
app.listen(3000, function() {
    console.log("Server running on port 3000");
});