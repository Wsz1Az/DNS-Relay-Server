/* dns_parser.c */
#include "dns_parser.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <ctype.h>

// 添加网络字节序转换头文件
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

// 解析域名，将DNS格式的域名转换为可读的字符串格式
char* parse_domain_name(const unsigned char* buffer, int* offset) {
    char* domain = malloc(256);
    if (domain == NULL) {
        perror("在parse_domain_name中内存分配失败");
        return NULL;
    }
    int domain_len = 0;
    int pos = *offset;
    int max_len = 255;
    int jumped = 0;
    int jump_count = 0;
    int next_pos = 0;

    //DNS格式的域名以0为结尾
    while (buffer[pos] != 0) {
        // 防止无限循环
        if (jump_count > 10) {
            fprintf(stderr, "域名压缩指针循环过多\n");
            free(domain);
            return NULL;
        }

        int len = buffer[pos];
        if ((len & 0xC0) == 0xC0) {
            if (!jumped) {
                next_pos = pos + 2;
                jumped = 1;
            }
            //计算指针位置
            pos = ((len & 0x3F) << 8) | buffer[pos + 1];
            jump_count++;
            continue;
        }

        //添加（.）号之前的检查
        if (domain_len > 0) {
            if (domain_len + 1 >= max_len) {
                 fprintf(stderr, "域名缓冲区过长: %s\n", domain);
                 free(domain);
                 return NULL;
            }
            domain[domain_len++] = '.';
        }
        //添加标签前的检查
        if (domain_len + len >= max_len) {
             fprintf(stderr, "域名标签过长: %s\n", domain);
             free(domain);
             return NULL;
        }
        memcpy(domain + domain_len, buffer + pos + 1, len);
        domain_len += len;
        pos += len + 1;
    }

    domain[domain_len] = '\0';

    //更新DNS数据包的解析位置，确保下次解析时从正确的位置开始
    if (jumped) {
        *offset = next_pos;
    } else {
        *offset = pos + 1;
    }

    printf("解析的域名: %s\n", domain); // 添加调试输出
    return domain;
}

//将字符串格式的域名转化为DNS格式
int format_domain_name(const char* domain, unsigned char* output_buffer, int buffer_size) {
    int current_pos = 0;
    const char* start = domain;
    const char* end;

    while (*start != '\0') {
        end = start;
        while (*end != '\0' && *end != '.') {
            end++;
        }
        int label_len = end - start;
        //标签长度检查
        if (label_len > 63) {
             fprintf(stderr, "域名标签过长: %.*s\n", label_len, start);
             return -1; 
        }
        //缓冲区大小检查
        if (current_pos + label_len + 1 > buffer_size) {
            fprintf(stderr, "域名缓冲区太小: %s\n", domain);
            return -1;
        }
        //标签长度
        output_buffer[current_pos++] = label_len;
        //标签内容
        memcpy(output_buffer + current_pos, start, label_len);
       
        current_pos += label_len;
        if (*end == '.') {
            start = end + 1;
        }
        else {
            start = end;
        }
    }

    // 检查是否有足够空间写入结束符
    if (current_pos + 1 > buffer_size) {
         fprintf(stderr, "域名缓冲区太小，无法写入结束符: %s\n", domain);
         return -1;
    }
    output_buffer[current_pos++] = 0;

    return current_pos;
}

// 将问题部分从查询数据包复制到响应数据包    返回值：复制的问题部分的字节数
int copy_question_section(const unsigned char* query, unsigned char* response, int query_len) {
    
    int query_offset = sizeof(DNS_Header);
    int response_offset = sizeof(DNS_Header);

    //查找QNAME结束位置
    int qname_end_offset = query_offset;
    while(qname_end_offset < query_len && query[qname_end_offset] != 0) {
        int len = query[qname_end_offset];
        if ((len & 0xC0) == 0xC0) { // 压缩指针
            qname_end_offset += 2;
            goto qname_found;
        }
        qname_end_offset += len + 1;
    }

    if (qname_end_offset < query_len) {
        qname_end_offset += 1;
    }
    else {
        fprintf(stderr, "无效的查询格式：QNAME未终止\n");
        return 0;
    }

    int question_section_total_len;

qname_found:
    //域名长度 + QTYPE(2字节) + QCLASS(2字节)
    question_section_total_len = qname_end_offset - sizeof(DNS_Header) + 4;

    if (sizeof(DNS_Header) + question_section_total_len > query_len) {
         fprintf(stderr, "无效的查询格式：问题部分超出数据包长度\n");
         return 0;
    }
    memcpy(response + response_offset, query + sizeof(DNS_Header), question_section_total_len);
    return question_section_total_len;
}

// 构建DNS响应 (仅处理A记录)
void build_dns_response(const unsigned char* query, const char* ipv4_ip, unsigned char* response, int* response_len, int query_len) {
    // 复制原始查询头部以保留事务 ID
    memcpy(response, query, sizeof(DNS_Header));
    DNS_Header* header = (DNS_Header*)response;
    header->flags = htons(0x8180); // 标准响应
    header->ancount = htons(1);
    header->nscount = htons(0);
    header->arcount = htons(0);

    int offset = sizeof(DNS_Header);

    // 复制问题部分
    int question_len = copy_question_section(query, response, query_len);
    if (question_len == 0) {
        *response_len = 0; //表示错误
        return;
    }
    offset += question_len;

    // 添加回答部分   压缩指针指向问题部分的域名 (offset 12)
    response[offset++] = 0xC0;
    response[offset++] = 0x0C;

    // 类型 A 和类别 Internet
    uint16_t type = htons(DNS_TYPE_A);
    uint16_t class = htons(DNS_CLASS_IN);
    memcpy(response + offset, &type, 2);
    offset += 2;
    memcpy(response + offset, &class, 2);
    offset += 2;

    // 设置TTL（生存时间）
    uint32_t ttl = htonl(60); 
    memcpy(response + offset, &ttl, 4);
    offset += 4;

    // 数据长度 (IPv4 地址长度)
    uint16_t rdlength = htons(4);
    memcpy(response + offset, &rdlength, 2);
    offset += 2;

    // 解析IPv4地址并写入 RDATA
    struct in_addr ipv4_addr;
#ifdef _WIN32
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    int sa_len = sizeof(sa);
    if (WSAStringToAddressA((LPSTR)ipv4_ip, AF_INET, NULL, (LPSOCKADDR)&sa, &sa_len) == 0) {
        ipv4_addr = sa.sin_addr;
        memcpy(response + offset, &ipv4_addr.s_addr, 4);
        offset += 4;
    } 
    else {
        fprintf(stderr, "IPv4地址字符串转换为二进制格式失败: %s\n", ipv4_ip);
        offset += 4; //即使转换失败也保留4字节空间 
    }
#else
    if (inet_pton(AF_INET, ipv4_ip, &ipv4_addr) == 1) {
        memcpy(response + offset, &ipv4_addr.s_addr, 4);
        offset += 4;
    } else {
        fprintf(stderr, "IPv4地址字符串转换为二进制格式失败: %s\n", ipv4_ip);
        offset += 4;
    }
#endif

    *response_len = offset;
}

// 构建AAAA记录响应
void build_aaaa_response(const unsigned char* query, const char* ipv6_ip, unsigned char* response, int* response_len, int query_len) {
    // 复制原始查询头部以保留事务 ID
    memcpy(response, query, sizeof(DNS_Header));
    DNS_Header* header = (DNS_Header*)response;
    header->flags = htons(0x8180); // 标准响应
    header->ancount = htons(1);
    header->nscount = htons(0);
    header->arcount = htons(0);

    int offset = sizeof(DNS_Header);

    // 复制问题部分
    int question_len = copy_question_section(query, response, query_len);
    if (question_len == 0) {
         *response_len = 0; // Indicate error
         return;
    }
    offset += question_len;

    // 添加回答部分
    // 压缩指针指向问题部分的域名 (offset 12)
    response[offset++] = 0xC0;
    response[offset++] = 0x0C;

    // 类型 AAAA 和类 IN
    uint16_t type = htons(DNS_TYPE_AAAA);
    uint16_t class = htons(DNS_CLASS_IN);
    memcpy(response + offset, &type, 2);
    offset += 2;
    memcpy(response + offset, &class, 2);
    offset += 2;

    // TTL
    uint32_t ttl = htonl(60); // 60秒TTL
    memcpy(response + offset, &ttl, 4);
    offset += 4;

    // 数据长度 (AAAA 地址长度)
    uint16_t rdlength = htons(16);
    memcpy(response + offset, &rdlength, 2);
    offset += 2;

    // 解析IPv6地址并写入 RDATA
    struct in6_addr ipv6_addr;
#ifdef _WIN32
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin6_family = AF_INET6;
    int sa_len = sizeof(sa);
    if (WSAStringToAddressA((LPSTR)ipv6_ip, AF_INET6, NULL, (LPSOCKADDR)&sa, &sa_len) == 0) {
        memcpy(response + offset, &sa.sin6_addr.s6_addr, 16);
        offset += 16;
    } else {
        fprintf(stderr, "IPv6地址字符串转换为二进制格式失败: %s\n", ipv6_ip);
        offset += 16; 
    }
#else
    if (inet_pton(AF_INET6, ipv6_ip, &ipv6_addr) == 1) {
        memcpy(response + offset, &ipv6_addr.s6_addr, 16);
        offset += 16;
    } else {
        fprintf(stderr, "IPv6地址字符串转换为二进制格式失败: %s\n", ipv6_ip);
        offset += 16; 
    }
#endif
    *response_len = offset;
}

// 构建MX记录响应
void build_mx_response(const unsigned char* query, const char* exchange, uint16_t preference,
                      unsigned char* response, int* response_len, int query_len) {
    // 复制原始查询头部以保留事务 ID
    memcpy(response, query, sizeof(DNS_Header));
    DNS_Header* header = (DNS_Header*)response;
    header->flags = htons(0x8180); // 标准响应
    header->ancount = htons(1);
    header->nscount = htons(0);
    header->arcount = htons(0);

    int offset = sizeof(DNS_Header);

    // 复制问题部分
    int question_len = copy_question_section(query, response, query_len);
    if (question_len == 0) {
         *response_len = 0; // Indicate error
         return;
    }
    offset += question_len;

    // 添加回答部分
    // 压缩指针指向问题部分的域名 (offset 12)
    response[offset++] = 0xC0;
    response[offset++] = 0x0C;

    // 类型 MX 和类 IN
    uint16_t type = htons(DNS_TYPE_MX);
    uint16_t class = htons(DNS_CLASS_IN);
    memcpy(response + offset, &type, 2);
    offset += 2;
    memcpy(response + offset, &class, 2);
    offset += 2;

    // TTL
    uint32_t ttl = htonl(60);
    memcpy(response + offset, &ttl, 4);
    offset += 4;

    // 格式化 mail exchange 域名
    unsigned char formatted_exchange[256]; 
    int formatted_len = format_domain_name(exchange, formatted_exchange, sizeof(formatted_exchange));

    if (formatted_len < 0) {
        fprintf(stderr, "邮件交换域名格式化失败: %s\n", exchange);
         uint16_t rdlength = htons(0);
         memcpy(response + offset, &rdlength, 2);
         offset += 2;
    } 
    else {
        // 数据长度 (2 字节 preference + 格式化后的域名长度)
        uint16_t rdlength = htons(2 + formatted_len);
        memcpy(response + offset, &rdlength, 2);
        offset += 2;

        // 优先级 (网络字节序)
        uint16_t net_preference = htons(preference);
        memcpy(response + offset, &net_preference, 2);
        offset += 2;

        // 邮件服务器域名
        memcpy(response + offset, formatted_exchange, formatted_len);
        offset += formatted_len;
    }

    *response_len = offset;
}

// 构建PTR记录响应
void build_ptr_response(const unsigned char* query, const char* ptrdname,
                       unsigned char* response, int* response_len, int query_len) {
    // 复制原始查询头部以保留事务 ID
    memcpy(response, query, sizeof(DNS_Header));
    DNS_Header* header = (DNS_Header*)response;
    header->flags = htons(0x8180); // 标准响应
    header->ancount = htons(1);
    header->nscount = htons(0);
    header->arcount = htons(0);

    int offset = sizeof(DNS_Header);

    // 复制问题部分
     int question_len = copy_question_section(query, response, query_len);
    if (question_len == 0) {
         *response_len = 0; 
         return;
    }
    offset += question_len;

    // 添加回答部分
    // 压缩指针指向问题部分的域名 (offset 12)
    response[offset++] = 0xC0;
    response[offset++] = 0x0C;

    // 类型 PTR 和类 IN
    uint16_t type = htons(DNS_TYPE_PTR);
    uint16_t class = htons(DNS_CLASS_IN);
    memcpy(response + offset, &type, 2);
    offset += 2;
    memcpy(response + offset, &class, 2);
    offset += 2;

    // TTL
    uint32_t ttl = htonl(60); 
    memcpy(response + offset, &ttl, 4);
    offset += 4;

    // 格式化 ptrdname 域名
    unsigned char formatted_ptrdname[256]; 
    int formatted_len = format_domain_name(ptrdname, formatted_ptrdname, sizeof(formatted_ptrdname));

     if (formatted_len < 0) {
        fprintf(stderr, "PTR记录域名格式化失败: %s\n", ptrdname);
         uint16_t rdlength = htons(0);
         memcpy(response + offset, &rdlength, 2);
         offset += 2;
    } 
    else {
        // 数据长度 (格式化后的域名长度)
        uint16_t rdlength = htons(formatted_len);
        memcpy(response + offset, &rdlength, 2);
        offset += 2;

        // PTR记录指向的域名
        memcpy(response + offset, formatted_ptrdname, formatted_len);
        offset += formatted_len;
    }
    *response_len = offset;
}