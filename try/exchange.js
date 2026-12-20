// Fixed test data only. No route configuration, storage or network requests.
import { Identity } from "../clients/motepost_portable.mjs";

const button = document.querySelector("button");
const status = document.querySelector("#status");
const put = (id, text) => { document.getElementById(id).textContent = text; };

button.disabled = false;
status.textContent = "Ready. This tab will generate two temporary identities.";
button.addEventListener("click", async () => {
  button.disabled = true;
  document.body.dataset.state = status.dataset.state = "running";
  status.textContent = "Checking both messages…";
  for (const id of ["sealed", "verified", "replay", "trace"]) put(id, "…");
  try {
    const [lark, finch] = await Promise.all([Identity.generate(), Identity.generate()]);
    const question = await lark.sealId(finch.address, { text: "Is the build ready?" });
    const received = await finch.open(lark.address, question.packet);
    if (received.id !== question.id || received.body.text !== "Is the build ready?") throw new Error();
    put("sealed", "Question verified · " + received.id);
    const reply = await finch.sealId(lark.address, {
      text: "Yes, all tests passed.", reply_to: received.id, data: { ready: true },
    });
    const result = await lark.open(finch.address, reply.packet);
    if (result.id !== reply.id || result.body.reply_to !== question.id || !result.body.data.ready) throw new Error();
    put("verified", "Reply verified · " + result.id);
    let replay = false;
    try {
      await finch.open(lark.address, question.packet);
    } catch (error) {
      replay = error.code === "replay" && error.id === question.id;
    }
    if (!replay) throw new Error();
    put("replay", "Duplicate rejected · " + question.id);
    put("trace", JSON.stringify({ profile: 1, question, reply, received: result.body, replay }, null, 2));
    status.textContent = "Both signatures verified. Finch rejected the duplicate.";
    document.body.dataset.state = status.dataset.state = "done";
    button.firstChild.textContent = "Run again ";
  } catch {
    status.textContent = "The local exchange failed. Try a current browser with Ed25519 and X25519, or run motepost demo.";
    document.body.dataset.state = status.dataset.state = "error";
  } finally {
    button.disabled = false;
  }
});
