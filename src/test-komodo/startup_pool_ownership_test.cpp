#include "startup_solution_pool.h"
#include <cassert>
#include <future>
#include <iostream>
template<class E, class F> void Reject(F f) {
    bool rejected=false; try {f();} catch(const E&) {rejected=true;}
    assert(rejected);
}
int main() {
    auto noop=[](std::vector<unsigned char>&){};
    {StartupSolutionPool p(1,1,32);
     Reject<std::logic_error>([&]{p.Submit(0,noop);});
     Reject<std::out_of_range>([&]{p.Submit(1,noop);});
     auto i=p.Acquire();p.Buffer(i).resize(1);p.Submit(i,noop);p.Finish();
     Reject<std::runtime_error>([&]{p.Submit(i,noop);});}
    {StartupSolutionPool p(1,1,32);
     std::promise<void> entered, release;auto gate=release.get_future().share();
     auto i=p.Acquire();
     p.Submit(i,[&](std::vector<unsigned char>&){entered.set_value();gate.wait();});
     entered.get_future().wait();
     Reject<std::logic_error>([&]{p.Submit(i,noop);});
     Reject<std::logic_error>([&]{p.Buffer(i);});
     release.set_value();p.Finish();}
    {StartupSolutionPool p(1,1,32);auto i=p.Acquire();p.Cancel();
     Reject<std::runtime_error>([&]{p.Submit(i,noop);});}
    {StartupSolutionPool p(1,1,32);auto i=p.Acquire();
     Reject<std::logic_error>([&]{p.Finish();});
     Reject<std::logic_error>([&]{p.Submit(i,noop);});}
    {StartupSolutionPool p(1,1,32);auto i=p.Acquire();p.Submit(i,noop);
     // Acquiring again proves the old submission has been released.
     auto j=p.Acquire();p.Submit(j,noop);p.Finish();}
    {StartupSolutionPool p(1,1,32);p.Submit(p.Acquire(),[](std::vector<unsigned char>&){throw std::runtime_error("first failure");});
     try {p.Finish();assert(false);}catch(const std::runtime_error& e){assert(std::string(e.what())=="first failure");}}
    {StartupSolutionPool p(1,2,32);size_t capacity=0;
     auto i=p.Acquire(),j=p.Acquire();capacity=p.Buffer(i).capacity()+p.Buffer(j).capacity();
     assert(p.InitialCapacityBytes()==capacity && capacity>=64);
     p.Submit(i,noop);p.Submit(j,noop);p.Finish();}
    std::cout << "PASS: ownership/index transitions, duplicate submit, cancel/close, outstanding lease, first failure\n";
}
