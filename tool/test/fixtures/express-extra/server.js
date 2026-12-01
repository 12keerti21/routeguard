const express = require("express")
const { corsMiddleware } = require("./cors")
const Item = require("./item")
const Pages = require("./pages")
const rawAdmin = require("./controllers/admin")

const app = express()
const router = express.Router()
const inDevelopment = process.env.NODE_ENV === "development"

function createControlPlaneAuthMiddleware(config, scope) {
	return (req, res, next) => next()
}
function auth(req, res, next) {
	next()
}
function wrapController(controller) {
	return controller
}
const admin = wrapController(rawAdmin)

if (inDevelopment) app.use(corsMiddleware)

app.post("/internal/credentials/resolve", createControlPlaneAuthMiddleware(config, "credentials:read"), resolve)
app.get("/system/ping", (req, res) => res.send("pong"))
app.get("/metrics", (req, res) => res.send(""))
app.head("/items/:id", async (req, res) => res.json(await Item.findById(req.params.id)))
router.delete("/uploads/:uuid", auth, async (req, res) => {
	await Item.findOneAndDelete({ uuid: req.params.uuid })
	res.sendStatus(204)
})
app.use("/api", router)

app.get("/admin/members", auth, admin.getMembers)
app.delete("/dashboards/:id", auth, admin.deleteDashboard)
app.delete("/reports/:id", auth, admin.deleteReport)
app.get("/feature/:id/log", auth, (req, res) => res.json([]))
app.post("/projects/:id/config", auth, (req, res) => res.json({}))
app.post("/admin/maintenance/login", (req, res) => res.json({}))
app.get("/system/liveness", (req, res) => res.send("ok"))
app.get("/public/config", (req, res) => res.json({}))
app.get("/allusers", async (req, res) => res.json(await userService.getAllUsers()))
app.get("/me/users", auth, async (req, res) => res.json(await userService.getAllUsers()))
app.post("/mcp/:flowId", async (req, res) => res.json(await flowByIdAndToken(req.params.flowId, req.headers.authorization)))
app.post("/shares/:share_id/files", auth, async (req, res) => res.json(await Item.findById(req.params.share_id)))

async function flowByIdAndToken(flowId, token) {
	const flow = await Item.findOne({ where: { id: flowId } })
	if (!crypto.timingSafeEqual(Buffer.from(flow.token), Buffer.from(token))) throw new Error("Invalid token")
	return flow
}

// a route registered in a return statement is still a route
function mountPages(webRouter) {
	return webRouter.get("/university/*", Pages.getPage)
}

function mcpCors(res) {
	res.header("Access-Control-Allow-Origin", "*")
	res.header("Access-Control-Allow-Credentials", "true")
}

function resolve(req, res) {
	res.json({})
}

module.exports = { app, mountPages, mcpCors }

// the service checks the right; the handler writes after it
async function prepareMetric(data) {
	if (!permissionsFor(data).canCreateMetric(data)) throw new Error("forbidden")
	return data
}
app.post("/metric-definitions", auth, async (req, res) => res.json(await Item.create(await prepareMetric(req.body))))
app.post("/catalogue", auth, async (req, res) => res.json(await Item.create(req.body)))
