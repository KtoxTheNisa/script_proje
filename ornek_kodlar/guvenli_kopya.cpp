#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

std::string safe_label_at(const std::vector<std::string> &labels, std::size_t idx) {
    if (idx >= labels.size()) {
        throw std::out_of_range("index out of bounds");
    }
    return labels.at(idx);
}
