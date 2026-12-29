#include "i18n.h"
#include "tm.h"

static const char *const MSG_EN[] = {
#define X(id, en, pt, es) en,
    TM_MESSAGES(X)
#undef X
};

static const char *const MSG_PT[] = {
#define X(id, en, pt, es) pt,
    TM_MESSAGES(X)
#undef X
};

static const char *const MSG_ES[] = {
#define X(id, en, pt, es) es,
    TM_MESSAGES(X)
#undef X
};

static const struct { const char *code; const char *const *text; } LANGS[] = {
    { "en", MSG_EN }, { "pt", MSG_PT }, { "es", MSG_ES },
};
static size_t g_lang = 0;

void i18n_set_lang(const char *lang)
{
    g_lang = 0;
    for (size_t i = 0; lang && i < TM_COUNT(LANGS); i++) {
        if (tm_strnicmp(lang, LANGS[i].code, 2) == 0) g_lang = i;
    }
}

const char *i18n_lang(void)
{
    return LANGS[g_lang].code;
}

const char *T(tm_msg id)
{
    if ((unsigned)id >= M__COUNT) return "";
    return LANGS[g_lang].text[id];
}
