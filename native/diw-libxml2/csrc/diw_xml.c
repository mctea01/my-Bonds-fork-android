/*
 * SAX bridge between libxml2 and the wallet's Kotlin XML tree (diw.wallet.core.document.xml).
 *
 * diw_xml_parse reads one UTF-8 document with libxml2's SAX2 parser and writes its content as an event stream, so no
 * libxml2 structure crosses the language boundary. Entities are substituted, attributes are defaulted from the
 * internal DTD subset, and nothing outside the document is ever loaded: external DTDs and external entities are
 * refused (XML_PARSE_NO_XXE plus a resource loader that refuses everything), and libxml2's entity amplification
 * limits stay at their defaults.
 *
 * Event stream (integers little endian, strings as u32 byte length then UTF-8, length 0xFFFFFFFF for none):
 *   'D' name systemId              document type declaration
 *   'E' prefix localName uri u32 n  start of an element, then n attributes, each:
 *       u8 kind (0 namespace declaration, 1 attribute) u8 specified prefix localName uri value
 *       (a namespace declaration has prefix "xmlns" and the declared prefix as localName, or no prefix and
 *        localName "xmlns" for the default namespace; its uri is the declared namespace name)
 *   'e'                            end of an element
 *   'T' text                       character data
 *   'C' text                       CDATA section
 *   'M' text                       comment
 *   'P' target data                processing instruction
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#include <libxml/parser.h>
#include <libxml/parserInternals.h>
#include <libxml/SAX2.h>
#include <libxml/xmlerror.h>

#define DIW_XML_OK 0
#define DIW_XML_NOT_WELL_FORMED 1
#define DIW_XML_TOO_LARGE 2
#define DIW_XML_NO_MEMORY 3

typedef struct {
    unsigned char *data;
    size_t len;
    size_t cap;
    int failed;
    /* A namespace error that makes the document unusable (an undeclared prefix, a duplicate attribute, a reserved
       name rebound), and the first such or fatal error's message. */
    int ns_fatal;
    char *message;
} Out;

static const xmlChar XMLNS[] = "xmlns";

static Out *out_of(void *ctx) {
    return (Out *) ((xmlParserCtxtPtr) ctx)->_private;
}

static void put(void *ctx, Out *o, const void *p, size_t n) {
    if (o->failed) return;
    if (o->cap - o->len < n) {
        size_t cap = o->cap ? o->cap : 4096;
        while (cap - o->len < n) {
            if (cap > SIZE_MAX / 2) { o->failed = 1; xmlStopParser((xmlParserCtxtPtr) ctx); return; }
            cap *= 2;
        }
        unsigned char *d = (unsigned char *) realloc(o->data, cap);
        if (d == NULL) { o->failed = 1; xmlStopParser((xmlParserCtxtPtr) ctx); return; }
        o->data = d;
        o->cap = cap;
    }
    memcpy(o->data + o->len, p, n);
    o->len += n;
}

static void put_u8(void *ctx, Out *o, unsigned char v) {
    put(ctx, o, &v, 1);
}

static void put_u32(void *ctx, Out *o, uint32_t v) {
    unsigned char b[4] = { (unsigned char) v, (unsigned char) (v >> 8), (unsigned char) (v >> 16), (unsigned char) (v >> 24) };
    put(ctx, o, b, 4);
}

static void put_strn(void *ctx, Out *o, const xmlChar *s, size_t n) {
    if (s == NULL) { put_u32(ctx, o, 0xFFFFFFFFu); return; }
    if (n >= 0xFFFFFFFFu) { o->failed = 1; xmlStopParser((xmlParserCtxtPtr) ctx); return; }
    put_u32(ctx, o, (uint32_t) n);
    put(ctx, o, s, n);
}

static void put_str(void *ctx, Out *o, const xmlChar *s) {
    put_strn(ctx, o, s, s == NULL ? 0 : strlen((const char *) s));
}

static void on_internal_subset(void *ctx, const xmlChar *name, const xmlChar *external_id, const xmlChar *system_id) {
    Out *o = out_of(ctx);
    put_u8(ctx, o, 'D');
    put_str(ctx, o, name);
    put_str(ctx, o, system_id);
    xmlSAX2InternalSubset(ctx, name, external_id, system_id);
}

static void on_start(void *ctx, const xmlChar *localname, const xmlChar *prefix, const xmlChar *uri,
                     int nb_namespaces, const xmlChar **namespaces, int nb_attributes, int nb_defaulted,
                     const xmlChar **attributes) {
    Out *o = out_of(ctx);
    int i;
    put_u8(ctx, o, 'E');
    put_str(ctx, o, prefix);
    put_str(ctx, o, localname);
    put_str(ctx, o, uri);
    put_u32(ctx, o, (uint32_t) (nb_namespaces + nb_attributes));
    for (i = 0; i < nb_namespaces; i++) {
        const xmlChar *p = namespaces[2 * i];
        const xmlChar *u = namespaces[2 * i + 1];
        put_u8(ctx, o, 0);
        put_u8(ctx, o, 1);
        if (p == NULL) {
            put_str(ctx, o, NULL);
            put_str(ctx, o, XMLNS);
        } else {
            put_str(ctx, o, XMLNS);
            put_str(ctx, o, p);
        }
        put_str(ctx, o, NULL);
        put_str(ctx, o, u == NULL ? (const xmlChar *) "" : u);
    }
    for (i = 0; i < nb_attributes; i++) {
        const xmlChar **a = attributes + 5 * i;
        put_u8(ctx, o, 1);
        put_u8(ctx, o, i < nb_attributes - nb_defaulted ? 1 : 0);
        put_str(ctx, o, a[1]);
        put_str(ctx, o, a[0]);
        put_str(ctx, o, a[2]);
        put_strn(ctx, o, a[3], (size_t) (a[4] - a[3]));
    }
}

static void on_end(void *ctx, const xmlChar *localname, const xmlChar *prefix, const xmlChar *uri) {
    (void) localname;
    (void) prefix;
    (void) uri;
    put_u8(ctx, out_of(ctx), 'e');
}

static void on_characters(void *ctx, const xmlChar *ch, int len) {
    Out *o = out_of(ctx);
    put_u8(ctx, o, 'T');
    put_strn(ctx, o, ch, (size_t) len);
}

static void on_cdata(void *ctx, const xmlChar *ch, int len) {
    Out *o = out_of(ctx);
    put_u8(ctx, o, 'C');
    put_strn(ctx, o, ch, (size_t) len);
}

static void on_comment(void *ctx, const xmlChar *value) {
    Out *o = out_of(ctx);
    /* Comments of the DTD are not document nodes. */
    if (((xmlParserCtxtPtr) ctx)->inSubset) return;
    put_u8(ctx, o, 'M');
    put_str(ctx, o, value);
}

static void on_pi(void *ctx, const xmlChar *target, const xmlChar *data) {
    Out *o = out_of(ctx);
    if (((xmlParserCtxtPtr) ctx)->inSubset) return;
    put_u8(ctx, o, 'P');
    put_str(ctx, o, target);
    put_str(ctx, o, data == NULL ? (const xmlChar *) "" : data);
}

static xmlParserErrors refuse_resource(void *ctxt, const char *url, const char *public_id, xmlResourceType type,
                                       xmlParserInputFlags flags, xmlParserInputPtr *out) {
    (void) ctxt;
    (void) url;
    (void) public_id;
    (void) type;
    (void) flags;
    *out = NULL;
    return XML_IO_ENOENT;
}

static char *copy_message(const char *prefix, const xmlError *e) {
    char line[64];
    const char *m = (e != NULL && e->message != NULL) ? e->message : "";
    size_t n;
    char *s;
    line[0] = 0;
    if (e != NULL && e->line > 0) {
        snprintf(line, sizeof line, " (line %d, column %d)", e->line, e->int2);
    }
    n = strlen(prefix) + strlen(m) + strlen(line) + 1;
    s = (char *) malloc(n);
    if (s == NULL) return NULL;
    snprintf(s, n, "%s%s%s", prefix, m, line);
    /* libxml2 messages end with a line feed. */
    {
        char *nl = strchr(s, '\n');
        if (nl != NULL) memmove(nl, nl + 1, strlen(nl + 1) + 1);
    }
    return s;
}

/*
 * Namespace errors that the JDK parser, and so the Kotlin parser, accept are not fatal here either: colons in entity,
 * notation and processing instruction names, a name of one leading colon and no other (":" or ":a", read with no
 * prefix) and namespace names that are not valid URIs (such as IRIs).
 */
static int tolerated(const xmlError *e) {
    if (e->code == XML_NS_ERR_QNAME) {
        const char *name = e->str1;
        return name != NULL && name[0] == ':' && strchr(name + 1, ':') == NULL;
    }
    return e->code == XML_NS_ERR_COLON || e->code == XML_WAR_NS_URI || e->code == XML_WAR_NS_URI_RELATIVE ||
           e->code == XML_WAR_NS_COLUMN;
}

static void on_error(void *data, const xmlError *e) {
    Out *o = (Out *) data;
    int fatal = e->level == XML_ERR_FATAL;
    if (e->domain == XML_FROM_NAMESPACE && e->level >= XML_ERR_ERROR && !tolerated(e)) {
        o->ns_fatal = 1;
        fatal = 1;
    }
    if (fatal && o->message == NULL) {
        o->message = copy_message(e->code == XML_ERR_RESOURCE_LIMIT ? "limit: " : "", e);
    }
}

int diw_xml_parse(const unsigned char *text, size_t len, unsigned char **out, size_t *out_len, char **error) {
    xmlSAXHandler sax;
    xmlParserCtxtPtr ctxt;
    xmlDocPtr doc;
    Out o;
    int status;
    int options;

    *out = NULL;
    *out_len = 0;
    *error = NULL;
    if (len > INT_MAX) return DIW_XML_TOO_LARGE;

    xmlInitParser();
    memset(&sax, 0, sizeof sax);
    xmlSAXVersion(&sax, 2);
    /* Keep libxml2's own handlers for the DTD (entity and attribute declarations feed substitution and defaults);
       replace the ones that would build content nodes. */
    sax.internalSubset = on_internal_subset;
    sax.startElementNs = on_start;
    sax.endElementNs = on_end;
    sax.characters = on_characters;
    sax.ignorableWhitespace = on_characters;
    sax.cdataBlock = on_cdata;
    sax.comment = on_comment;
    sax.processingInstruction = on_pi;
    sax.reference = NULL;

    ctxt = xmlNewSAXParserCtxt(&sax, NULL);
    if (ctxt == NULL) return DIW_XML_NO_MEMORY;
    memset(&o, 0, sizeof o);
    ctxt->_private = &o;
    xmlCtxtSetResourceLoader(ctxt, refuse_resource, NULL);
    /* Errors come here and are never printed. */
    xmlCtxtSetErrorHandler(ctxt, on_error, &o);

    options = XML_PARSE_NOENT | XML_PARSE_DTDATTR | XML_PARSE_NO_XXE | XML_PARSE_NONET | XML_PARSE_NO_SYS_CATALOG |
              XML_PARSE_IGNORE_ENC;
    doc = xmlCtxtReadMemory(ctxt, (const char *) text, (int) len, NULL, "UTF-8", options);
    if (doc != NULL) xmlFreeDoc(doc);

    status = xmlCtxtGetStatus(ctxt);
    if (o.failed) {
        free(o.data);
        free(o.message);
        xmlFreeParserCtxt(ctxt);
        return DIW_XML_NO_MEMORY;
    }
    if ((status & (XML_STATUS_NOT_WELL_FORMED | XML_STATUS_CATASTROPHIC_ERROR)) || o.ns_fatal) {
        if (o.message == NULL) {
            const xmlError *e = xmlCtxtGetLastError(ctxt);
            o.message = copy_message(e != NULL && e->code == XML_ERR_RESOURCE_LIMIT ? "limit: " : "", e);
        }
        *error = o.message;
        free(o.data);
        xmlFreeParserCtxt(ctxt);
        return DIW_XML_NOT_WELL_FORMED;
    }
    free(o.message);
    xmlFreeParserCtxt(ctxt);
    *out = o.data;
    *out_len = o.len;
    return DIW_XML_OK;
}

void diw_xml_free(void *p) {
    free(p);
}
