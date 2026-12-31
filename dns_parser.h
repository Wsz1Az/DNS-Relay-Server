/* dns_parser.h */
#ifndef DNS_PARSER_H
#define DNS_PARSER_H

#include <stdint.h>

// DNS 记录类型
#define DNS_TYPE_A     1
#define DNS_TYPE_CNAME 5
#define DNS_TYPE_MX    15
#define DNS_TYPE_AAAA  28
#define DNS_TYPE_PTR   12

// DNS 类
#define DNS_CLASS_IN   1

// DNS 响应码
#define DNS_RCODE_NOERROR  0
#define DNS_RCODE_FORMERR  1
#define DNS_RCODE_SERVFAIL 2
#define DNS_RCODE_NXDOMAIN 3
#define DNS_RCODE_NOTIMP   4
#define DNS_RCODE_REFUSED  5

// DNS 头部结构
typedef struct {
    uint16_t id;      // 标识符
    uint16_t flags;   // 各种标志位
    uint16_t qdcount; // 问题数
    uint16_t ancount; // 回答数
    uint16_t nscount; // 授权记录数
    uint16_t arcount; // 附加记录数
} DNS_Header;

// 函数声明
char* parse_domain_name(const unsigned char* buffer, int* offset);
int format_domain_name(const char* domain, unsigned char* output_buffer, int buffer_size);
int copy_question_section(const unsigned char* query, unsigned char* response, int query_len);
void build_dns_response(const unsigned char* query, const char* ipv4_ip, unsigned char* response, int* response_len, int query_len);
void build_aaaa_response(const unsigned char* query, const char* ipv6_ip, unsigned char* response, int* response_len, int query_len);
void build_mx_response(const unsigned char* query, const char* exchange, uint16_t preference, unsigned char* response, int* response_len, int query_len);
void build_ptr_response(const unsigned char* query, const char* ptrdname, unsigned char* response, int* response_len, int query_len);

#endif