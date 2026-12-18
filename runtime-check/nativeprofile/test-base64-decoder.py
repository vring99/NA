"""Compare the production decoder with the installed implementation over canonical and malformed data."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


def function(source, signature):
    """Extract the exact decoder body, retaining its limit, padding and failure-output behavior."""
    begin=source.index(signature);end=source.index('{',begin)+1;depth=1
    while depth:
        depth+=(source[end]=='{')-(source[end]=='}');end+=1
    return source[begin:end]


class Base64DecoderTest(unittest.TestCase):
    """Fast decoding must retain every accepted byte and reject every original malformed input."""

    def test_equivalence_and_bounds(self):
        """Use all byte values, every quartet position, fuzzed padding and exact encoded-size limits."""
        source=(ROOT/'runtime/auth_protocol.hpp').read_text(encoding='utf-8')
        current=function(source,'inline bool unbase64(')
        reference=(ROOT/'base64-reference.hpp').read_text(encoding='utf-8')
        encoder=function(source,'inline std::string base64(')
        fixture=r'''
#include <array>
#include <cstdint>
#include <cstdio>
#include <random>
#include <string>
''' + encoder+'\n'+reference+'\n'+current+r'''
int checks=0,failures=0;
/** Compare both the result and the partial failure output against the actual installed decoder. */
void compare(const std::string &text,size_t limit){
    std::string expected="old",actual="new";
    const bool old_ok=unbase64_reference(text,expected,limit),new_ok=unbase64(text,actual,limit);
    ++checks;if(old_ok!=new_ok||expected!=actual){++failures;std::fprintf(stderr,"FAIL decoder input_bytes=%zu limit=%zu\n",text.size(),limit);}
}
/** Exercise exact bounds and adversarial quartet structure under address/undefined-behavior sanitizers. */
int main(){
    for(size_t length=0;length<258;++length){
        std::string bytes;for(size_t i=0;i<length;++i)bytes.push_back(static_cast<char>(i));
        const auto encoded=base64(bytes);compare(encoded,90000);compare(encoded,encoded.size());
        if(!encoded.empty())compare(encoded,encoded.size()-1);
        std::string decoded;const bool ok=unbase64(encoded,decoded);
        ++checks;if(ok!=!bytes.empty()||(ok&&decoded!=bytes))++failures;
    }
    for(const char *initial:{"AA==","AAA=","AAAA","////","AB==","AAB="})
        for(size_t position=0;position<4;++position)for(unsigned byte=0;byte<256;++byte){
            std::string text=initial;text[position]=static_cast<char>(byte);compare(text,90000);
        }
    std::mt19937 random(0x4e415052);
    for(unsigned index=0;index<30000;++index){
        const size_t length=random()%129;std::string text;
        for(size_t offset=0;offset<length;++offset)text.push_back(static_cast<char>(random()%256));
        compare(text,random()%200);
    }
    const std::string large(69592,'x');const auto encoded=base64(large);
    compare(encoded,1048576);compare(encoded,90000);compare(encoded,encoded.size());compare(encoded,encoded.size()-1);
    compare("YWJj====",90000);compare("YWJjAA=A",90000);compare("YWJjAA==",90000);
    std::printf("base64_decoder checks=%d failures=%d\n",checks,failures);return failures?1:0;
}
'''
        compiler=shutil.which('g++') or shutil.which('clang++')
        self.assertIsNotNone(compiler)
        with tempfile.TemporaryDirectory(prefix='na-base64-') as directory:
            path=Path(directory);source_file=path/'fixture.cpp';binary=path/'fixture'
            source_file.write_text(fixture,encoding='utf-8')
            built=subprocess.run([compiler,'-std=c++17','-O2','-fsanitize=address,undefined','-fno-omit-frame-pointer',str(source_file),'-o',str(binary)],capture_output=True,text=True)
            self.assertEqual(built.returncode,0,built.stdout+built.stderr)
            result=subprocess.run([str(binary)],capture_output=True,text=True,timeout=25)
            print(result.stdout,end='')
            self.assertEqual(result.returncode,0,result.stderr)


if __name__=='__main__':
    unittest.main()
