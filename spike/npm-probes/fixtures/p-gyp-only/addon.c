// Smallest possible Node-API addon: it exists only so `node-gyp rebuild` has
// something real to compile.
#include <node_api.h>

static napi_value Init(napi_env env, napi_value exports) {
  (void)env;
  return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, Init)
