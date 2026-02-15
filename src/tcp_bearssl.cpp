/*
  BearSSL glue layer for ESPAsyncTCP

  This file provides the bridge between the lwIP raw TCP API and the BearSSL
  TLS engine, allowing for non-blocking, asynchronous TLS communication.

  FULLY PATCHED & COMPATIBLE VERSION:
  - Includes a WDT-safe patch for the BearSSL engine to prevent resets during
    handshake on ESP8266.
  - Adds PROGMEM awareness to automatically handle certificates from flash,
    fixing LoadStoreError crashes.
  - Replaces large, fixed-size I/O buffers with smaller, configurable split
    buffers to drastically reduce RAM usage per client and increase scalability.
*/

#include "tcp_bearssl.h"

#include <WiFiClientSecureBearSSL.h>
#include <bearssl/bearssl_pem.h>
#include <lwip/tcp.h>
#include <pgmspace.h>

#include <memory>
#include <vector>

#include "ESPAsyncTCP.h"
#include "async_config.h"

extern "C" {
#include "inner.h"
}

// =================== START: INLINED SSL ENGINE PATCH ===================
extern "C" {

static void make_ready_in(br_ssl_engine_context* rc) {
  rc->ixa = rc->ixb = 0;
  rc->ixc = 5;
  if (rc->iomode == BR_IO_IN) {
    rc->iomode = BR_IO_INOUT;
  }
}

static unsigned char* recvpld_buf(const br_ssl_engine_context* rc,
                                  size_t* len) {
  switch (rc->iomode) {
    case BR_IO_IN:
    case BR_IO_INOUT:
      *len = rc->ixb - rc->ixa;
      return (*len == 0) ? NULL : (rc->ibuf + rc->ixa);
    default:
      *len = 0;
      return NULL;
  }
}

static void recvpld_ack(br_ssl_engine_context* rc, size_t len) {
  rc->ixa += len;
  if (rc->ixa == rc->ixb) {
    if (rc->ixc == 0) {
      make_ready_in(rc);
    } else {
      rc->ixa = rc->ixb = 5;
    }
  }
}

static unsigned char* sendpld_buf(const br_ssl_engine_context* rc,
                                  size_t* len) {
  switch (rc->iomode) {
    case BR_IO_OUT:
    case BR_IO_INOUT:
      *len = rc->oxb - rc->oxa;
      return (*len == 0) ? NULL : (rc->obuf + rc->oxa);
    default:
      *len = 0;
      return NULL;
  }
}

static void sendpld_flush(br_ssl_engine_context* rc, int force) {
  size_t xlen;
  unsigned char* buf;
  if (rc->oxa == rc->oxb) {
    return;
  }
  xlen = rc->oxa - rc->oxc;
  if (xlen == 0 && !force) {
    return;
  }
  buf = rc->out.vtable->encrypt(&rc->out.vtable, rc->record_type_out,
                                rc->version_out, rc->obuf + rc->oxc, &xlen);
  rc->oxb = rc->oxa = (size_t)(buf - rc->obuf);
  rc->oxc = rc->oxa + xlen;
}

static void sendpld_ack(br_ssl_engine_context* rc, size_t len) {
  if (rc->iomode == BR_IO_INOUT && rc->ibuf == rc->obuf) {
    rc->iomode = BR_IO_OUT;
  }
  rc->oxa += len;
  if (rc->oxa >= rc->oxb) {
    rc->oxb = rc->oxa + 1;
    sendpld_flush(rc, 0);
  }
}

// *** CRITICAL FIX: Added yield() inside the loop ***
static void jump_handshake(br_ssl_engine_context* cc, int action) {
  // Bound handshake work per call so we always return to the event loop.
  int loop_guard = 32;
  while (loop_guard-- > 0) {
    yield();

    size_t hlen_in, hlen_out;
    cc->hbuf_in = recvpld_buf(cc, &hlen_in);
    if (cc->hbuf_in != NULL && cc->record_type_in == BR_SSL_APPLICATION_DATA) {
      hlen_in = 0;
    }
    cc->saved_hbuf_out = cc->hbuf_out = sendpld_buf(cc, &hlen_out);
    if (cc->hbuf_out != NULL && br_ssl_engine_has_pld_to_send(cc)) {
      hlen_out = 0;
    }
    cc->hlen_in = hlen_in;
    cc->hlen_out = hlen_out;
    cc->action = action;

    cc->hsrun(&cc->cpu);

    if (br_ssl_engine_closed(cc)) {
      return;
    }
    if (cc->hbuf_out != cc->saved_hbuf_out) {
      sendpld_ack(cc, cc->hbuf_out - cc->saved_hbuf_out);
    }
    if (hlen_in != cc->hlen_in) {
      recvpld_ack(cc, hlen_in - cc->hlen_in);
      if (cc->hlen_in == 0) {
        action = 0;
        continue;
      }
    }
    return;
  }
  TCP_SSL_DEBUG("[TCP_SSL] jump_handshake deferred after loop guard\n");
}

static void recvrec_ack(br_ssl_engine_context* rc, size_t len) {
  unsigned char* pbuf;
  size_t pbuf_len;
  if (rc->iomode == BR_IO_INOUT && rc->ibuf == rc->obuf) {
    rc->iomode = BR_IO_IN;
  }
  rc->ixb = (rc->ixa += len);
  rc->ixc -= len;
  if (rc->ixa < 5) {
    return;
  }
  if (rc->ixa == 5) {
    unsigned version;
    unsigned rlen;
    rc->record_type_in = rc->ibuf[0];
    version = br_dec16be(rc->ibuf + 1);
    if ((version >> 8) != 3) {
      br_ssl_engine_fail(rc, BR_ERR_UNSUPPORTED_VERSION);
      return;
    }
    if (rc->version_in != 0 && rc->version_in != version) {
      br_ssl_engine_fail(rc, BR_ERR_BAD_VERSION);
      return;
    }
    rc->version_in = version;
    rlen = br_dec16be(rc->ibuf + 3);
    if (rc->incrypt) {
      if (!rc->in.vtable->check_length(&rc->in.vtable, rlen)) {
        br_ssl_engine_fail(rc, BR_ERR_BAD_LENGTH);
        return;
      }
      if (rlen > (rc->ibuf_len - 5)) {
        br_ssl_engine_fail(rc, BR_ERR_TOO_LARGE);
        return;
      }
    } else {
      if (rlen > 16384) {
        br_ssl_engine_fail(rc, BR_ERR_BAD_LENGTH);
        return;
      }
    }
    if (rlen == 0) {
      make_ready_in(rc);
    } else {
      rc->ixa = rc->ixb = 5;
      rc->ixc = rlen;
    }
    return;
  }
  if (!rc->incrypt) {
    rc->ixa = 5;
    return;
  }
  if (rc->ixc != 0) {
    return;
  }
  pbuf_len = rc->ixa - 5;
  pbuf = rc->in.vtable->decrypt(&rc->in.vtable, rc->record_type_in,
                                rc->version_in, rc->ibuf + 5, &pbuf_len);
  if (pbuf == 0) {
    br_ssl_engine_fail(rc, BR_ERR_BAD_MAC);
    return;
  }
  rc->ixa = (size_t)(pbuf - rc->ibuf);
  rc->ixb = rc->ixa + pbuf_len;
  if (rc->ixa == rc->ixb) {
    make_ready_in(rc);
  }
}

void br_ssl_engine_recvrec_ack_WDT_fixed(br_ssl_engine_context* cc,
                                         size_t len) {
  int records_processed_limit = 8;
  recvrec_ack(cc, len);

  if (br_ssl_engine_closed(cc)) {
    return;
  }

  while (records_processed_limit-- > 0) {
    unsigned char* buf;
    size_t plen;

    yield();
    buf = recvpld_buf(cc, &plen);
    if (buf == NULL) {
      return;
    }

    switch (cc->record_type_in) {
      case BR_SSL_CHANGE_CIPHER_SPEC:
      case BR_SSL_ALERT:
      case BR_SSL_HANDSHAKE:
        jump_handshake(cc, 0);
        if (br_ssl_engine_closed(cc)) {
          return;
        }
        break;
      case BR_SSL_APPLICATION_DATA:
        if (cc->application_data == 1) {
          return;
        }
        if (cc->application_data == 2) {
          recvpld_ack(cc, plen);
          break;
        }
      default:
        br_ssl_engine_fail(cc, BR_ERR_UNEXPECTED);
        return;
    }
  }
}
}
// ===================  END: INLINED SSL ENGINE PATCH  ===================

BearSSL_SSL_CTX::~BearSSL_SSL_CTX() {
  for (auto& cert : chain_vector) {
    free(cert.data);
  }
  delete pk;
  delete[] _cert_ram_copy;
  delete[] _key_ram_copy;
}

struct tcp_ssl_pcb {
  struct tcp_pcb* tcp;
  br_ssl_client_context sc_client;
  br_ssl_server_context sc_server;
  br_x509_minimal_context xc;
  unsigned char inbuf[ASYNC_TCP_SSL_BUFFER_SIZE];
  unsigned char outbuf[ASYNC_TCP_SSL_BUFFER_SIZE];
  bool is_server;
  bool handshake_done;
  void* arg;
  tcp_ssl_data_cb_t on_data;
  tcp_ssl_handshake_cb_t on_handshake;
  tcp_ssl_error_cb_t on_error;
  SSL dummy_ssl;
  struct tcp_ssl_pcb* next;
};

static tcp_ssl_pcb* tcp_ssl_pcbs = nullptr;
static void process_ssl_engine(tcp_ssl_pcb* ssl_pcb);

static tcp_ssl_pcb* find_ssl_pcb(struct tcp_pcb* pcb) {
  tcp_ssl_pcb* iter = tcp_ssl_pcbs;
  while (iter) {
    if (iter->tcp == pcb) {
      return iter;
    }
    iter = iter->next;
  }
  return nullptr;
}

struct CertParseCtx {
  std::vector<br_x509_certificate>* certs;
  unsigned char* buf;
  size_t len;
  bool error;
};

static void append_to_cert_vector(void* ctx, const void* data, size_t len) {
  CertParseCtx* pctx = (CertParseCtx*)ctx;
  if (pctx->error) return;
  unsigned char* new_buf = (unsigned char*)realloc(pctx->buf, pctx->len + len);
  if (!new_buf) {
    pctx->error = true;
    free(pctx->buf);
    pctx->buf = nullptr;
    return;
  }
  pctx->buf = new_buf;
  memcpy(pctx->buf + pctx->len, data, len);
  pctx->len += len;
}

static size_t parse_certificates(const char* pem,
                                 std::vector<br_x509_certificate>& certs) {
  if (!pem) return 0;
  const unsigned char* data = (const unsigned char*)pem;
  size_t len = strlen(pem);
  br_pem_decoder_context pc;
  br_pem_decoder_init(&pc);
  CertParseCtx pctx;
  pctx.certs = &certs;
  pctx.buf = nullptr;
  pctx.len = 0;
  pctx.error = false;
  br_pem_decoder_setdest(&pc, append_to_cert_vector, &pctx);
  size_t pushed = 0;
  while (pushed < len) {
    size_t chunk_len = len - pushed;
    pushed += br_pem_decoder_push(&pc, data + pushed, chunk_len);
    if (pctx.error) {
      for (auto& cert : certs) free(cert.data);
      certs.clear();
      return 0;
    }
    int event = br_pem_decoder_event(&pc);
    if (event == BR_PEM_BEGIN_OBJ) {
      free(pctx.buf);
      pctx.buf = nullptr;
      pctx.len = 0;
    } else if (event == BR_PEM_END_OBJ) {
      if (pctx.buf && pctx.len > 0 &&
          strcmp(br_pem_decoder_name(&pc), "CERTIFICATE") == 0) {
        certs.push_back({pctx.buf, pctx.len});
      } else {
        free(pctx.buf);
      }
      pctx.buf = nullptr;
      pctx.len = 0;
    } else if (event < 0) {
      free(pctx.buf);
      for (auto& cert : certs) free(cert.data);
      certs.clear();
      return 0;
    }
  }
  return certs.size();
}

SSL_CTX* tcp_ssl_new_server_ctx(const char* cert_pem,
                                const char* private_key_pem,
                                const char* password) {
  (void)password;
  if (!cert_pem || !private_key_pem) return nullptr;
  BearSSL_SSL_CTX* ctx = new (std::nothrow) BearSSL_SSL_CTX();
  if (!ctx) return nullptr;
  if ((uint32_t)cert_pem >= 0x40200000) {
    size_t len = strlen_P(cert_pem) + 1;
    ctx->_cert_ram_copy = new (std::nothrow) char[len];
    if (!ctx->_cert_ram_copy) {
      delete ctx;
      return nullptr;
    }
    memcpy_P(ctx->_cert_ram_copy, cert_pem, len);
    cert_pem = ctx->_cert_ram_copy;
  }
  if ((uint32_t)private_key_pem >= 0x40200000) {
    size_t len = strlen_P(private_key_pem) + 1;
    ctx->_key_ram_copy = new (std::nothrow) char[len];
    if (!ctx->_key_ram_copy) {
      delete ctx;
      return nullptr;
    }
    memcpy_P(ctx->_key_ram_copy, private_key_pem, len);
    private_key_pem = ctx->_key_ram_copy;
  }
  if (parse_certificates(cert_pem, ctx->chain_vector) == 0) {
    delete ctx;
    return nullptr;
  }
  ctx->pk = new (std::nothrow) BearSSL::PrivateKey(private_key_pem);
  if (!ctx->pk) {
    delete ctx;
    return nullptr;
  }
  if (!ctx->pk->getRSA() && !ctx->pk->getEC()) {
    delete ctx;
    return nullptr;
  }
  return (SSL_CTX*)ctx;
}

int tcp_ssl_new_client(struct tcp_pcb* pcb) {
  tcp_ssl_pcb* ssl_pcb = new (std::nothrow) tcp_ssl_pcb();
  if (!ssl_pcb) return -1;
  ssl_pcb->tcp = pcb;
  ssl_pcb->is_server = false;
  ssl_pcb->handshake_done = false;
  ssl_pcb->arg = nullptr;
  ssl_pcb->on_data = nullptr;
  ssl_pcb->on_handshake = nullptr;
  ssl_pcb->on_error = nullptr;
  br_ssl_client_init_full(&ssl_pcb->sc_client, &ssl_pcb->xc, NULL, 0);
  br_ssl_engine_set_buffers_bidi(&ssl_pcb->sc_client.eng, ssl_pcb->inbuf,
                                 sizeof(ssl_pcb->inbuf), ssl_pcb->outbuf,
                                 sizeof(ssl_pcb->outbuf));
  ssl_pcb->next = tcp_ssl_pcbs;
  tcp_ssl_pcbs = ssl_pcb;
  process_ssl_engine(ssl_pcb);
  return 0;
}

static const uint16_t LITE_SUITES[] = {
    BR_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    BR_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, 0};

int tcp_ssl_new_server(struct tcp_pcb* pcb, SSL_CTX* ssl_ctx) {
  if (!pcb || !ssl_ctx) return -1;
  tcp_ssl_pcb* ssl_pcb = new (std::nothrow) tcp_ssl_pcb();
  if (!ssl_pcb) return -1;
  ssl_pcb->tcp = pcb;
  ssl_pcb->is_server = true;
  ssl_pcb->handshake_done = false;
  ssl_pcb->arg = nullptr;
  ssl_pcb->on_data = nullptr;
  ssl_pcb->on_handshake = nullptr;
  ssl_pcb->on_error = nullptr;
  BearSSL_SSL_CTX* ctx = (BearSSL_SSL_CTX*)ssl_ctx;
  if (ctx->pk && ctx->pk->getRSA()) {
    br_ssl_server_init_full_rsa(&ssl_pcb->sc_server, ctx->chain_vector.data(),
                                ctx->chain_vector.size(), ctx->pk->getRSA());
  } else if (ctx->pk && ctx->pk->getEC()) {
    br_ssl_server_init_full_ec(
        &ssl_pcb->sc_server, ctx->chain_vector.data(), ctx->chain_vector.size(),
        BR_KEYTYPE_KEYX | BR_KEYTYPE_SIGN, ctx->pk->getEC());
  } else {
    delete ssl_pcb;
    return -1;
  }
  br_ssl_engine_set_suites(&ssl_pcb->sc_server.eng, LITE_SUITES,
                           (sizeof(LITE_SUITES) / sizeof(LITE_SUITES[0])) - 1);
  br_ssl_engine_set_buffers_bidi(&ssl_pcb->sc_server.eng, ssl_pcb->inbuf,
                                 sizeof(ssl_pcb->inbuf), ssl_pcb->outbuf,
                                 sizeof(ssl_pcb->outbuf));
  ssl_pcb->next = tcp_ssl_pcbs;
  tcp_ssl_pcbs = ssl_pcb;
  return 0;
}

int tcp_ssl_free(struct tcp_pcb* pcb) {
  tcp_ssl_pcb* iter = tcp_ssl_pcbs;
  tcp_ssl_pcb* prev = nullptr;
  while (iter) {
    if (iter->tcp == pcb) {
      if (prev) {
        prev->next = iter->next;
      } else {
        tcp_ssl_pcbs = iter->next;
      }
      delete iter;
      return 0;
    }
    prev = iter;
    iter = iter->next;
  }
  return -1;
}

static void process_ssl_engine(tcp_ssl_pcb* ssl_pcb) {
  if (!ssl_pcb) return;
  br_ssl_engine_context* eng =
      ssl_pcb->is_server ? &ssl_pcb->sc_server.eng : &ssl_pcb->sc_client.eng;
  int loop_limiter = 10;
  while (loop_limiter-- > 0) {
    yield();
    uint32_t state = br_ssl_engine_current_state(eng);
    if (state & BR_SSL_CLOSED) {
      int err = br_ssl_engine_last_error(eng);
      if (err != BR_ERR_OK && ssl_pcb->on_error) {
        ssl_pcb->on_error(ssl_pcb->arg, ssl_pcb->tcp, err);
      }
      return;
    }
    bool work_done_in_iteration = false;
    size_t len;
    unsigned char* buf = br_ssl_engine_sendrec_buf(eng, &len);
    if (len > 0) {
      if (tcp_sndbuf(ssl_pcb->tcp) >= len) {
        tcp_write(ssl_pcb->tcp, buf, len, TCP_WRITE_FLAG_COPY);
        br_ssl_engine_sendrec_ack(eng, len);
        tcp_output(ssl_pcb->tcp);
        work_done_in_iteration = true;
      }
    }
    buf = br_ssl_engine_recvapp_buf(eng, &len);
    if (len > 0) {
      if (ssl_pcb->on_data) {
        ssl_pcb->on_data(ssl_pcb->arg, ssl_pcb->tcp, buf, len);
      }
      br_ssl_engine_recvapp_ack(eng, len);
      work_done_in_iteration = true;
    }
    if (!ssl_pcb->handshake_done && (state & BR_SSL_RECVAPP)) {
      ssl_pcb->handshake_done = true;
      if (ssl_pcb->on_handshake) {
        ssl_pcb->on_handshake(ssl_pcb->arg, ssl_pcb->tcp, &ssl_pcb->dummy_ssl);
      }
      work_done_in_iteration = true;
    }
    if (!work_done_in_iteration) {
      break;
    }
  }
}

int tcp_ssl_write(struct tcp_pcb* pcb, const uint8_t* data, size_t len) {
  tcp_ssl_pcb* ssl_pcb = find_ssl_pcb(pcb);
  if (!ssl_pcb) return -1;
  br_ssl_engine_context* eng;
  if (ssl_pcb->is_server)
    eng = &ssl_pcb->sc_server.eng;
  else
    eng = &ssl_pcb->sc_client.eng;
  if (!(br_ssl_engine_current_state(eng) & BR_SSL_SENDAPP)) return 0;
  size_t wlen;
  unsigned char* buf = br_ssl_engine_sendapp_buf(eng, &wlen);
  if (wlen == 0) {
    process_ssl_engine(ssl_pcb);
    return 0;
  }
  size_t clen = (len > wlen) ? wlen : len;
  memcpy(buf, data, clen);
  br_ssl_engine_sendapp_ack(eng, clen);
  br_ssl_engine_flush(eng, 0);
  process_ssl_engine(ssl_pcb);
  return clen;
}

int tcp_ssl_read(struct tcp_pcb* pcb, struct pbuf* p) {
  tcp_ssl_pcb* ssl_pcb = find_ssl_pcb(pcb);
  if (!ssl_pcb) {
    pbuf_free(p);
    return -1;
  }
  br_ssl_engine_context* eng =
      ssl_pcb->is_server ? &ssl_pcb->sc_server.eng : &ssl_pcb->sc_client.eng;
  size_t pbuf_offset = 0;
  const size_t MAX_CHUNK_SIZE = 512;
  const int MAX_BUFFER_WAIT_LOOPS = 32;
  while (pbuf_offset < p->tot_len) {
    yield();
    size_t engine_buf_len;
    unsigned char* engine_buf = br_ssl_engine_recvrec_buf(eng, &engine_buf_len);
    if (engine_buf_len == 0) {
      int wait_loops = MAX_BUFFER_WAIT_LOOPS;
      do {
        process_ssl_engine(ssl_pcb);
        yield();
        engine_buf = br_ssl_engine_recvrec_buf(eng, &engine_buf_len);
      } while (engine_buf_len == 0 && !(br_ssl_engine_current_state(eng) & BR_SSL_CLOSED) &&
               --wait_loops > 0);

      if (br_ssl_engine_current_state(eng) & BR_SSL_CLOSED) {
        pbuf_free(p);
        return -1;
      }
      if (engine_buf_len == 0) {
        // Do not silently drop TLS records; fail hard so caller closes socket.
        pbuf_free(p);
        return -1;
      }
    }
    size_t remaining_pbuf = p->tot_len - pbuf_offset;
    size_t to_copy = remaining_pbuf;
    if (to_copy > engine_buf_len) to_copy = engine_buf_len;
    if (to_copy > MAX_CHUNK_SIZE) to_copy = MAX_CHUNK_SIZE;
    if (to_copy == 0) break;

    pbuf_copy_partial(p, engine_buf, to_copy, pbuf_offset);
    pbuf_offset += to_copy;

    br_ssl_engine_recvrec_ack_WDT_fixed(eng, to_copy);

    process_ssl_engine(ssl_pcb);
    if (br_ssl_engine_current_state(eng) & BR_SSL_CLOSED) {
      pbuf_free(p);
      return -1;
    }
  }
  tcp_recved(pcb, p->tot_len);
  pbuf_free(p);
  process_ssl_engine(ssl_pcb);
  if (br_ssl_engine_current_state(eng) & BR_SSL_CLOSED) {
    return -1;
  }
  return 0;
}

SSL* tcp_ssl_get_ssl(struct tcp_pcb* pcb) {
  tcp_ssl_pcb* ssl_pcb = find_ssl_pcb(pcb);
  return ssl_pcb ? &ssl_pcb->dummy_ssl : nullptr;
}

bool tcp_ssl_has(struct tcp_pcb* pcb) { return find_ssl_pcb(pcb) != nullptr; }

void tcp_ssl_arg(struct tcp_pcb* pcb, void* arg) {
  tcp_ssl_pcb* ssl_pcb = find_ssl_pcb(pcb);
  if (ssl_pcb) ssl_pcb->arg = arg;
}

void tcp_ssl_data(struct tcp_pcb* pcb, tcp_ssl_data_cb_t cb) {
  tcp_ssl_pcb* ssl_pcb = find_ssl_pcb(pcb);
  if (ssl_pcb) ssl_pcb->on_data = cb;
}

void tcp_ssl_handshake(struct tcp_pcb* pcb, tcp_ssl_handshake_cb_t cb) {
  tcp_ssl_pcb* ssl_pcb = find_ssl_pcb(pcb);
  if (ssl_pcb) ssl_pcb->on_handshake = cb;
}

void tcp_ssl_err(struct tcp_pcb* pcb, tcp_ssl_error_cb_t cb) {
  tcp_ssl_pcb* ssl_pcb = find_ssl_pcb(pcb);
  if (ssl_pcb) ssl_pcb->on_error = cb;
}
