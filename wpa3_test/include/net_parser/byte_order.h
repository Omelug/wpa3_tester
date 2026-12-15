#pragma once
#include <array>
#include <bit>
#include <cassert>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>

namespace wpa3_tester::byte_order {

static_assert(std::endian::native == std::endian::little ||
              std::endian::native == std::endian::big,
              "byte_order requires a little- or big-endian target");

namespace detail {

template <std::unsigned_integral T>
constexpr std::array<uint8_t, sizeof(T)> to_bytes(const T value, const std::endian order) {
	auto v = value;
	if constexpr (std::endian::native == std::endian::little) {
		if(order == std::endian::big) v = std::byteswap(v);
	} else {
		if(order == std::endian::little) v = std::byteswap(v);
	}
	return std::bit_cast<std::array<uint8_t, sizeof(T)>>(v);
}

template <std::unsigned_integral T>
constexpr T from_bytes(const std::array<uint8_t, sizeof(T)> &bytes, const std::endian order) {
	auto v = std::bit_cast<T>(bytes);
	if constexpr (std::endian::native == std::endian::little) {
		if(order == std::endian::big) v = std::byteswap(v);
	} else {
		if(order == std::endian::little) v = std::byteswap(v);
	}
	return v;
}

template <std::unsigned_integral T>
constexpr void store(std::span<uint8_t> dst, const size_t off, const T value,
                     const std::endian order) {
	assert(off <= dst.size() && sizeof(T) <= dst.size() - off);
	const auto bytes = to_bytes(value, order);
	for(size_t i = 0; i < bytes.size(); ++i) dst[off + i] = bytes[i];
}

template <std::unsigned_integral T>
constexpr T load(const uint8_t *p, const std::endian order) {
	std::array<uint8_t, sizeof(T)> bytes{};
	for(size_t i = 0; i < bytes.size(); ++i) bytes[i] = p[i];
	return from_bytes<T>(bytes, order);
}

}

// Convert between a numeric value and its byte representation in the requested order.
template <std::unsigned_integral T>
constexpr std::array<uint8_t, sizeof(T)> to_le(const T value) {
	return detail::to_bytes(value, std::endian::little);
}

template <std::unsigned_integral T>
constexpr std::array<uint8_t, sizeof(T)> to_be(const T value) {
	return detail::to_bytes(value, std::endian::big);
}

template <std::unsigned_integral T>
constexpr T from_le(const std::array<uint8_t, sizeof(T)> &bytes) {
	return detail::from_bytes<T>(bytes, std::endian::little);
}

template <std::unsigned_integral T>
constexpr T from_be(const std::array<uint8_t, sizeof(T)> &bytes) {
	return detail::from_bytes<T>(bytes, std::endian::big);
}

// Store a value at off in dst using little-/big-endian wire order.
template <std::unsigned_integral T>
constexpr void store_le(const std::span<uint8_t> dst, const size_t off, const T value) {
	detail::store(dst, off, value, std::endian::little);
}

template <std::unsigned_integral T>
constexpr void store_be(const std::span<uint8_t> dst, const size_t off, const T value) {
	detail::store(dst, off, value, std::endian::big);
}

// Load a value from p using little-/big-endian wire order.
template <std::unsigned_integral T>
constexpr T load_le(const uint8_t *p) {
	return detail::load<T>(p, std::endian::little);
}

template <std::unsigned_integral T>
constexpr T load_be(const uint8_t *p) {
	return detail::load<T>(p, std::endian::big);
}

template <std::unsigned_integral T>
constexpr T load_le(const std::span<const uint8_t> src, const size_t off = 0) {
	return detail::load<T>(src.data() + off, std::endian::little);
}

template <std::unsigned_integral T>
constexpr T load_be(const std::span<const uint8_t> src, const size_t off = 0) {
	return detail::load<T>(src.data() + off, std::endian::big);
}

}
