// Ready-made Lambda handler: guard, then forward to XDEFEND_UPSTREAM (any origin, any language). Set the handler to
// forwarder.handler; environment: XDEFEND_UPSTREAM (required), XDEFEND_MODE (observe | block), XDEFEND_DISABLE.
// THIS FORWARDS TRAFFIC to the one origin you configure. See front/README.md.
import { createOriginForwarder } from "./index.js";

export const handler = createOriginForwarder();
