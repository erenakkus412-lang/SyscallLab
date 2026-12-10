// ============================================================
// InteractivePrompt.cpp — by Eren Taha Akkus
// ============================================================
#include "InteractivePrompt.hpp"
#include "ActionEngine.hpp"
#include <iostream>
#include <string>

namespace SyscallLab::IP {

    static std::string trim(std::string s) {
        size_t a = s.find_first_not_of(" \t\r\n");
        if (a == std::string::npos) return "";
        size_t b = s.find_last_not_of(" \t\r\n");
        return s.substr(a, b - a + 1);
    }

    std::string AskOne(const char* label, const char* defVal, const char* help) {
        std::string prompt = std::string("  ") + label;
        if (defVal && *defVal) prompt += std::string(" [") + defVal + "]";
        if (help && *help)    prompt += std::string("  ") + help;
        prompt += ": ";
        std::string v = trim(SyscallLab::ActionEngine::ReadInput(prompt.c_str()));
        if (v.empty() && defVal) v = defVal;
        return v;
    }

    std::vector<std::string> Ask(const char* title,
                                 std::initializer_list<Field> fields) {
        std::cout << "\n+-----------------------------------------------------------+\n";
        std::cout <<   "| " << title << "\n";
        std::cout <<   "+-----------------------------------------------------------+\n";
        std::vector<std::string> out;
        out.reserve(fields.size());
        for (const auto& f : fields) {
            out.push_back(AskOne(f.label, f.defVal, f.help));
        }
        std::cout << "\n";
        return out;
    }

    void PrintHeader(const char* title) {
        std::cout << "\n============================================================\n";
        std::cout <<   " " << title << "\n";
        std::cout <<   "                                        by Eren Taha Akkus\n";
        std::cout <<   "============================================================\n";
    }

    void PrintSection(const char* label) {
        std::cout << "\n-- " << label << " ----------------------\n";
    }

} // namespace SyscallLab::IP
