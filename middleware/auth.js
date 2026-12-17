const SECRET = process.env.JWT_SECRET || "my-secret-key"
const jwt = require("jsonwebtoken")

const auth = (req, res, next) => {
    const authHeader = req.headers.authorization
    if (!authHeader) {
        return res.status(401).json({ error: "Требуется токен авторизации" })
    }

    const [scheme, token] = authHeader.split(" ")
    if (!/^Bearer$/i.test(scheme) ||  !token) {
        return res.status(401).json({ error: "Неверный формат токена" })
    }

    try {
        req.user = jwt.verify(token, SECRET)
        return next()
    } catch (error) {
        return res.status(401).json({ error: "Неверный или истёкший токен" })
    }
}

module.exports = { auth, SECRET }
