#pragma once

#include <cstddef>
#include <utility>

template <typename T>
class SimpleIntrusiveList {
  static_assert(std::is_same<decltype(std::declval<T>().next), T*>::value,
                "Template type must have public 'T* next' member");

 public:
  typedef T value_type;
  typedef value_type* value_ptr_type;
  typedef value_ptr_type* value_ptr_ptr_type;

  SimpleIntrusiveList() : _head(nullptr), _tail(&_head) {}

  inline bool empty() const { return _head == nullptr; }

  inline void push_back(value_ptr_type obj) {
    if (obj) {
      obj->next = nullptr;
      *_tail = obj;
      _tail = &obj->next;
    }
  }

  inline value_ptr_type pop_front() {
    auto rv = _head;
    if (_head) {
      if (_tail == &_head->next) {
        _tail = &_head;
      }
      _head = _head->next;
    }
    return rv;
  }

 private:
  value_ptr_type _head;
  value_ptr_ptr_type _tail;
};