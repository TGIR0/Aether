/*
 * Portable C99 smoke test for libaether.so (Android arm64/armv7/x86_64 & Linux).
 * Loads libaether.so via dlopen(), validates SDK v2 multi-instance lifecycle,
 * schema validation, push events, log callback, hot-reload, and network/Doze hooks.
 */
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aether.h"

static int g_events = 0;

static void on_event(void *user_data, const char *event_json) {
    int *counter = (int *)user_data;
    (*counter)++;
    printf("[event] %s\n", event_json ? event_json : "(null)");
}

static void on_log(void *user_data, int32_t level, const char *target, const char *msg) {
    (void)user_data;
    printf("[log:%d %s] %s\n", level, target ? target : "", msg ? msg : "");
}

static uint64_t parse_u64_field(const char *json, const char *key) {
    const char *p = strstr(json, key);
    if (!p) return 0;
    p += strlen(key);
    while (*p == ' ' || *p == ':' || *p == '"') p++;
    return strtoull(p, NULL, 10);
}

int main(int argc, char **argv) {
    const char *lib_path = argc > 1 ? argv[1] : "./libaether.so";
    void *h = dlopen(lib_path, RTLD_NOW);
    if (!h) {
        fprintf(stderr, "dlopen(%s) failed: %s\n", lib_path, dlerror());
        return 1;
    }

    uint32_t (*fn_schema)(void) = dlsym(h, "aether_schema_version");
    void (*fn_free)(char *) = dlsym(h, "aether_string_free");
    char *(*fn_ver)(void) = dlsym(h, "aether_version");
    char *(*fn_log)(aether_log_cb, void *, int32_t) = dlsym(h, "aether_set_log_cb");
    char *(*fn_val)(const char *) = dlsym(h, "aether_config_validate");
    char *(*fn_new)(const char *) = dlsym(h, "aether_instance_new");
    char *(*fn_upd)(uint64_t, const char *) = dlsym(h, "aether_instance_update_config");
    char *(*fn_ev)(uint64_t, aether_event_cb, void *) = dlsym(h, "aether_instance_set_event_cb");
    char *(*fn_net)(uint64_t, const char *) = dlsym(h, "aether_instance_notify_network_changed");
    char *(*fn_pwr)(uint64_t, int32_t) = dlsym(h, "aether_instance_notify_power_state");
    char *(*fn_stats)(uint64_t) = dlsym(h, "aether_instance_stats");
    char *(*fn_inst_free)(uint64_t) = dlsym(h, "aether_instance_free");

    if (!fn_schema || !fn_free || !fn_ver || !fn_val || !fn_new || !fn_upd || !fn_ev || !fn_net || !fn_pwr || !fn_stats || !fn_inst_free) {
        fprintf(stderr, "missing required SDK v2 symbol in %s\n", lib_path);
        return 2;
    }

    uint32_t sv = fn_schema();
    char *ver = fn_ver();
    printf("version=%s schema=%u\n", ver, sv);
    fn_free(ver);
    if (sv != 2) return 3;

    char *lr = fn_log(on_log, NULL, 3);
    fn_free(lr);

    const char *cfg_a = "{\"schema_version\":2,\"transport\":{\"protocol\":\"masque\",\"auto\":true},\"obfuscation\":{\"noize\":{\"preset\":\"stealth\"}}}";
    const char *cfg_b = "{\"schema_version\":2,\"transport\":{\"protocol\":\"wireguard\",\"wireguard\":{\"mtu\":1280}}}";

    char *vr = fn_val(cfg_a);
    printf("validate=%s\n", vr);
    int val_ok = strstr(vr, "\"valid\":true") != NULL;
    fn_free(vr);
    if (!val_ok) return 4;

    char *ra = fn_new(cfg_a);
    char *rb = fn_new(cfg_b);
    uint64_t id_a = parse_u64_field(ra, "\"instance\"");
    uint64_t id_b = parse_u64_field(rb, "\"instance\"");
    printf("instances: a=%llu b=%llu\n", (unsigned long long)id_a, (unsigned long long)id_b);
    fn_free(ra);
    fn_free(rb);
    if (!id_a || !id_b || id_a == id_b) return 5;

    fn_free(fn_ev(id_a, on_event, &g_events));
    fn_free(fn_net(id_a, "8.8.8.8,9.9.9.9"));
    fn_free(fn_pwr(id_a, 1));
    fn_free(fn_upd(id_a, "{\"routing\":{\"block\":\"ads.example\"}}"));

    char *sa = fn_stats(id_a);
    char *sb = fn_stats(id_b);
    printf("stats_a=%s\nstats_b=%s\n", sa, sb);
    int iso_ok = strstr(sa, "\"masque\"") != NULL && strstr(sb, "\"wireguard\"") != NULL;
    fn_free(sa);
    fn_free(sb);

    fn_free(fn_inst_free(id_a));
    fn_free(fn_inst_free(id_b));
    fn_free(fn_log(NULL, NULL, 0));
    dlclose(h);

    if (!iso_ok || g_events < 3) {
        fprintf(stderr, "smoke check failed: iso_ok=%d events=%d\n", iso_ok, g_events);
        return 6;
    }
    printf("SDK_V2_SMOKE_PASS events=%d\n", g_events);
    return 0;
}
