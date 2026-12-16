// Captures the real util.h LogPrintf path with the production format supplied
// by the runner directly from txdb.cpp, rather than a duplicated test format.
#include "util.h"
#include <cassert>
#include <cstdint>
#include <iostream>
#include <limits>
#include <map>
#include <sstream>
static std::string captured;
bool LogAcceptCategory(const char*) {return true;}
int LogPrintStr(const std::string &s) {captured+=s;return s.size();}
int main(int argc,char **argv) {
    assert(argc==2);
    const size_t workers=16, keys=(uint64_t(1)<<33)+3, buffers=62;
    const int K=15;
    const int64_t decode=(int64_t(1)<<34)+4,commit=decode+1,elapsed=decode+commit;
    const uint64_t metadata=(uint64_t(1)<<35)+6,pool=(uint64_t(1)<<33)+7;
    const uint64_t budget=(uint64_t(1)<<40)+8,busy=(uint64_t(1)<<36)+9,verified=keys;
    LogPrintf(argv[1],workers,K,keys,decode,commit,metadata+pool,metadata,pool,buffers,budget,elapsed,busy,verified);
    std::map<std::string,std::string> fields;
    std::istringstream input(captured);std::string word;
    while(input>>word) {auto at=word.find('=');if(at!=std::string::npos) fields.emplace(word.substr(0,at),word.substr(at+1));}
    const std::map<std::string,uint64_t> expected={
        {"workers",workers},{"verifiers",K},{"keys",keys},{"decode_ms",decode},{"commit_ms",commit},
        {"accounted_payload_hiwater",metadata+pool},{"metadata_accounted_bytes",metadata},
        {"pool_capacity_bytes",pool},{"pool_buffers",buffers},{"accounted_payload_budget",budget},
        {"metadata_accounted_final",0},{"elapsed_ms",elapsed},{"verify_cpu_ms",busy},{"verify_records",verified},{"rss_enforced",0}};
    for(const auto &field:expected) assert(fields.at(field.first)==std::to_string(field.second));
    assert(fields.at("unaccounted_transient_bytes")=="unavailable");
    assert(fields.size()==expected.size()+1);
    captured.clear();
    LogPrintf("%d",std::numeric_limits<uint64_t>::max());
    assert(captured=="18446744073709551615");
    std::cout<<"PASS: actual LogPrintf/tinyformat, every production summary field, >INT_MAX, UINT64_MAX\n";
}
