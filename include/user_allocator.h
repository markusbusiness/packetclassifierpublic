#pragma once

#include "api_types.h"
#include <cstddef>
#include <limits>
#include <stdexcept>

template<typename T> class UserAllocator
{
public:
    using value_type = T;
    using size_type = size_t;

private:
    MallocFunc malloc_func_ = nullptr;
    FreeFunc free_func_ = nullptr;

public:
    UserAllocator() noexcept = default;

    explicit UserAllocator(MallocFunc m_func, FreeFunc f_func) noexcept
        : malloc_func_(m_func), free_func_(f_func)
    {
    }

    template<typename U>
    UserAllocator(const UserAllocator<U> &other) noexcept
        : malloc_func_(other.get_malloc_func()), free_func_(other.get_free_func())
    {
    }

    T *allocate(size_t n)
    {
        if (!malloc_func_)
            throw std::runtime_error("Allocator not initialized.");
        return static_cast<T *>(malloc_func_(n * sizeof(T)));
    }

    void deallocate(T *p, size_t /*n*/) noexcept
    {
        if (free_func_)
        {
            free_func_(p);
        }
    }

    template<class U> struct rebind
    {
        using other = UserAllocator<U>;
    };

    MallocFunc get_malloc_func() const { return malloc_func_; }
    FreeFunc get_free_func() const { return free_func_; }

    friend bool operator==(const UserAllocator &a, const UserAllocator &b)
    {
        return a.malloc_func_ == b.malloc_func_ && a.free_func_ == b.free_func_;
    }
    friend bool operator!=(const UserAllocator &a, const UserAllocator &b) { return !(a == b); }
};