#include <stdint.h>
#include <string.h>
#include <parru_l4.h>
#include "expat.h"

typedef struct {
    int64_t elements;
    int64_t text_bytes;
} ExpatStats;

static void XMLCALL on_start(void *user_data, const XML_Char *name, const XML_Char **atts) {
    (void)name;
    (void)atts;
    ExpatStats *st = (ExpatStats *)user_data;
    st->elements++;
}

static void XMLCALL on_text(void *user_data, const XML_Char *s, int len) {
    (void)s;
    ExpatStats *st = (ExpatStats *)user_data;
    st->text_bytes += (int64_t)len;
}

int64_t parru_expat_selftest(int32_t seed) {
    (void)seed;
    const char *xml = "<parru><item id='1'>wasm64</item><item id='2'>patchfs</item><item id='3'>openlibm</item></parru>";
    ExpatStats st = {0, 0};
    XML_Parser p = XML_ParserCreate("UTF-8");
    if (!p) return -1;
    XML_SetHashSalt(p, (unsigned long)parru_l4_random_u64());
    XML_SetUserData(p, &st);
    XML_SetElementHandler(p, on_start, NULL);
    XML_SetCharacterDataHandler(p, on_text);
    enum XML_Status rc = XML_Parse(p, xml, (int)strlen(xml), XML_TRUE);
    XML_ParserFree(p);
    if (rc != XML_STATUS_OK || st.elements != 4 || st.text_bytes <= 0) {
        return -2;
    }
    return (st.elements << 32) | st.text_bytes;
}
