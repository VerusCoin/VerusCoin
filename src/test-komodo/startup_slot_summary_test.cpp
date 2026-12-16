// Capture util.h's real LogPrintf formatter with txdb.cpp's release format.
#include "util.h"
#include <cassert>
#include <iostream>
#include <map>
#include <sstream>
static std::string captured;
bool LogAcceptCategory(const char*){return true;}
int LogPrintStr(const std::string &s){captured+=s;return s.size();}
int main(int argc,char **argv) {
    assert(argc==2);
    for(const int64_t rssDelta : {INT64_MIN, int64_t(-12345), int64_t(0), INT64_MAX}) {
    captured.clear();
    const uint64_t logical=UINT64_MAX-100000,mapped=UINT64_MAX;
    LogPrintf(argv[1],logical,mapped,rssDelta,true);
    std::map<std::string,std::string> fields;
    std::istringstream in(captured);std::string word;
    while(in>>word){auto at=word.find('=');if(at!=std::string::npos) fields[word.substr(0,at)]=word.substr(at+1);}
    assert(fields.size()==4);
    assert(fields.at("logical_consumed_bytes")==std::to_string(logical));
    assert(fields.at("mapped_bytes")==std::to_string(mapped));
    assert(fields.at("observed_rss_delta_bytes")==std::to_string(rssDelta));
    assert(fields.at("rss_sample_available")=="1");
    }
    std::cout<<"PASS: actual LogPrintf slot telemetry, separate logical/mapped/RSS, signed delta, >INT_MAX\n";
}
