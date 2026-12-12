#pragma once
#include <array>
#include <mutex>
#include <string>

namespace nativeprofile::auth {
/** Memoize only successful pure signature calculations for two exact public-key/message/signature tuples. */
class SignatureMemo {
    struct Tuple { std::string key, message, signature; };
    std::array<Tuple, 2> tuples_{};
    size_t next_ = 0;
    std::mutex mutex_;
public:
    /** Contention, inherited fork locks and oversized inputs use normal verification without waiting or storing a verdict. */
    template<class Verify>
    bool verify(const std::string &message, const std::string &key, const std::string &signature, Verify calculate) {
        if (key.size() != 32 || signature.size() != 64) return false;
        if (message.size() > 786432) return calculate();
        std::unique_lock<std::mutex> guard(mutex_, std::try_to_lock);
        if (!guard.owns_lock()) return calculate();
        for (const auto &tuple : tuples_)
            if (tuple.key == key && tuple.message == message && tuple.signature == signature) return true;
        if (!calculate()) return false;
        tuples_[next_] = {key, message, signature};
        next_ = (next_ + 1) % tuples_.size();
        return true;
    }
};
} // namespace nativeprofile::auth
