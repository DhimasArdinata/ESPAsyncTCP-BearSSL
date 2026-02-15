/*
  Asynchronous TCP library for Espressif MCUs

  Copyright (c) 2016 Hristo Gochkov. All rights reserved.
  This file is part of the esp8266 core for Arduino environment.

  This library is free software; you can redistribute it and/or
  modify it under the terms of the GNU Lesser General Public
  License as published by the Free Software Foundation; either
  version 2.1 of the License, or (at your option) any later version.

  This library is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
  Lesser General Public License for more details.

  You should have received a copy of the GNU Lesser General Public
  License along with this library; if not, write to the Free Software
  Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
*/

#include "AsyncPrinter.h"

AsyncPrinter::AsyncPrinter()
    : _client(NULL),
      _data_cb(NULL),
      _data_arg(NULL),
      _close_cb(NULL),
      _close_arg(NULL),
      _tx_buffer(NULL),
      _tx_buffer_size(TCP_MSS),
      next(NULL) {}

AsyncPrinter::AsyncPrinter(AsyncClient* client, size_t txBufLen)
    : _client(client),
      _data_cb(NULL),
      _data_arg(NULL),
      _close_cb(NULL),
      _close_arg(NULL),
      _tx_buffer(NULL),
      _tx_buffer_size(txBufLen),
      next(NULL) {
  _attachCallbacks();
  _tx_buffer = new (std::nothrow) cbuf(_tx_buffer_size);
  if (_tx_buffer == NULL) {
    if (_client) _client->close();
  }
}

AsyncPrinter::~AsyncPrinter() {
  if (_client) {
    // Detach all callbacks to prevent use-after-free on the soon-to-be-deleted
    // 'this' pointer.
    _client->onData(nullptr, nullptr);
    _client->onDisconnect(nullptr, nullptr);
    _client->onPoll(nullptr, nullptr);
    _client->onAck(nullptr, nullptr);

    // Abort the connection to stop lwIP processing and free the PCB.
    _client->abort();

    // The onDisconnect handler is responsible for deleting the client, but we
    // have detached it. We must delete it ourselves to prevent a memory leak.
    delete _client;
    _client = nullptr;
  }
  _on_close();
}

void AsyncPrinter::onData(ApDataHandler cb, void* arg) {
  _data_cb = cb;
  _data_arg = arg;
}

void AsyncPrinter::onClose(ApCloseHandler cb, void* arg) {
  _close_cb = cb;
  _close_arg = arg;
}

int AsyncPrinter::connect(IPAddress ip, uint16_t port) {
  if (_client != NULL && connected()) return 0;
  _client = new (std::nothrow) AsyncClient();
  if (_client == NULL) {
    return 0;
  }

  _client->onConnect(
      [](void* obj, AsyncClient* c) { ((AsyncPrinter*)(obj))->_onConnect(c); },
      this);
  if (_client->connect(ip, port)) {
    uint32_t start = millis();
    while (_client && _client->state() < 4) {
      if (millis() - start > 5000) {
        _client->abort();
        _client = NULL;
        return 0;
      }
      delay(1);
    }
    return connected();
  }
  return 0;
}

int AsyncPrinter::connect(const char* host, uint16_t port) {
  if (_client != NULL && connected()) return 0;
  _client = new (std::nothrow) AsyncClient();
  if (_client == NULL) {
    return 0;
  }

  _client->onConnect(
      [](void* obj, AsyncClient* c) { ((AsyncPrinter*)(obj))->_onConnect(c); },
      this);
  if (_client->connect(host, port)) {
    uint32_t start = millis();
    while (_client && _client->state() < 4) {
      if (millis() - start > 5000) {
        _client->abort();
        _client = NULL;
        return 0;
      }
      delay(1);
    }
    return connected();
  }
  return 0;
}

void AsyncPrinter::_onConnect(AsyncClient* c) {
  (void)c;
  if (_tx_buffer != NULL) {
    cbuf* b = _tx_buffer;
    _tx_buffer = NULL;
    delete b;
  }
  _tx_buffer = new (std::nothrow) cbuf(_tx_buffer_size);
  if (_tx_buffer == NULL) {
    if (_client) _client->close();
    return;
  }

  _attachCallbacks();
}

AsyncPrinter::operator bool() { return connected(); }

size_t AsyncPrinter::write(uint8_t data) { return write(&data, 1); }

size_t AsyncPrinter::write(const uint8_t* data, size_t len) {
  if (_tx_buffer == NULL || !connected()) return 0;

  if (_tx_buffer->full()) {
    _sendBuffer();
  }

  size_t written = _tx_buffer->write((const char*)data, len);

  if (written > 0) {
    _sendBuffer();
  }

  return written;
}

bool AsyncPrinter::connected() {
  return (_client != NULL && _client->connected());
}

void AsyncPrinter::close() {
  if (_client != NULL) _client->close(true);
}

size_t AsyncPrinter::_sendBuffer() {
  if (_tx_buffer == NULL) return 0;
  size_t available = _tx_buffer->available();
  if (!connected() || !_client->canSend() || available == 0) return 0;
  size_t sendable = _client->space();
  if (sendable < available) available = sendable;
  char* out = new (std::nothrow) char[available];
  if (out == NULL) {
    return 0;
  }

  _tx_buffer->read(out, available);
  size_t sent = _client->write(out, available);
  delete[] out;  // FIX: Changed delete to delete[] for array
  return sent;
}

void AsyncPrinter::_onData(void* data, size_t len) {
  if (_data_cb) _data_cb(_data_arg, this, (uint8_t*)data, len);
}

void AsyncPrinter::_on_close() {
  if (_client != NULL) {
    _client = NULL;
  }
  if (_tx_buffer != NULL) {
    cbuf* b = _tx_buffer;
    _tx_buffer = NULL;
    delete b;
  }
  if (_close_cb) _close_cb(_close_arg, this);
}

void AsyncPrinter::_attachCallbacks() {
  if (!_client) return;
  _client->onPoll(
      [](void* obj, AsyncClient* c) {
        (void)c;
        ((AsyncPrinter*)(obj))->_sendBuffer();
      },
      this);
  _client->onAck(
      [](void* obj, AsyncClient* c, size_t len, uint32_t time) {
        (void)c;
        (void)len;
        (void)time;
        ((AsyncPrinter*)(obj))->_sendBuffer();
      },
      this);
  _client->onDisconnect(
      [](void* obj, AsyncClient* c) {
        ((AsyncPrinter*)(obj))->_on_close();
        delete c;
      },
      this);
  _client->onData(
      [](void* obj, AsyncClient* c, void* data, size_t len) {
        (void)c;
        ((AsyncPrinter*)(obj))->_onData(data, len);
      },
      this);
}